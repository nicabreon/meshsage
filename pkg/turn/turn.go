// Package turn implements short-lived coturn REST credentials distributed over
// authenticated, encrypted libp2p streams.
package turn

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libprotocol "github.com/libp2p/go-libp2p/core/protocol"
)

const (
	ProtocolID              = libprotocol.ID("/meshsage/turn/1.0.0")
	credentialTTL           = time.Hour
	refreshBefore           = 10 * time.Minute
	maxMessageBytes         = 8 * 1024
	maxCacheEntries         = 4096
	peerRequestInterval     = time.Second
	globalRequestsPerMinute = 600
)

type Credentials struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username"`
	Credential string   `json:"credential"`
	ExpiresAt  int64    `json:"expires_at"`
}

type wireResponse struct {
	OK         bool     `json:"ok"`
	URLs       []string `json:"urls,omitempty"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
	ExpiresAt  int64    `json:"expires_at,omitempty"`
	Error      string   `json:"error,omitempty"`
}

type cacheEntry struct {
	credentials Credentials
	expires     time.Time
}

// Server is bounded in both memory and request rate. A request never contains
// an identity field: the libp2p authenticated remote peer is the sole identity.
type Server struct {
	secret       []byte
	urls         []string
	now          func() time.Time
	mu           sync.Mutex
	cache        map[peer.ID]cacheEntry
	lastByPeer   map[peer.ID]time.Time
	globalWindow time.Time
	globalCount  int
}

// CredentialCache avoids repeated credential RPCs during one call setup. A
// cache entry inside the ten-minute renewal window is refreshed on the next
// explicit call to Get; this package never starts a background refresh loop.
type CredentialCache struct {
	mu      sync.Mutex
	byRelay map[clientCacheKey]Credentials
}

type clientCacheKey struct{ local, relay peer.ID }

func NewCredentialCache() *CredentialCache {
	return &CredentialCache{byRelay: make(map[clientCacheKey]Credentials)}
}

func (c *CredentialCache) Get(ctx context.Context, h host.Host, relay peer.ID) (Credentials, error) {
	if c == nil || h == nil {
		return Credentials{}, errors.New("missing credential cache or host")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	key := clientCacheKey{local: h.ID(), relay: relay}
	if creds, ok := c.byRelay[key]; ok && creds.ExpiresAt > time.Now().Add(refreshBefore).Unix() {
		return creds, nil
	}
	creds, err := Client(ctx, h, relay)
	if err != nil {
		return Credentials{}, err
	}
	if len(c.byRelay) >= 4 {
		for oldKey := range c.byRelay {
			if oldKey != key {
				delete(c.byRelay, oldKey)
				break
			}
		}
	}
	c.byRelay[key] = creds
	return creds, nil
}

func LoadServer(h host.Host, dedicated bool, secretFile, urlsConfig string) (*Server, error) {
	if !dedicated {
		return nil, errors.New("TURN service requires dedicated relay mode")
	}
	if h == nil {
		return nil, errors.New("TURN service requires a libp2p host")
	}
	if strings.TrimSpace(secretFile) == "" || strings.TrimSpace(urlsConfig) == "" {
		return nil, errors.New("TURN service requires MESH_TURN_SECRET_FILE and MESH_TURN_URLS")
	}
	info, err := os.Stat(secretFile)
	if err != nil {
		return nil, fmt.Errorf("stat TURN secret: %w", err)
	}
	if info.Mode().Perm()&0037 != 0 {
		return nil, errors.New("TURN secret file must not allow group writes or any world access")
	}
	secret, err := os.ReadFile(secretFile)
	if err != nil {
		return nil, fmt.Errorf("read TURN secret: %w", err)
	}
	secret = []byte(strings.TrimSpace(string(secret)))
	if len(secret) < 32 {
		return nil, errors.New("TURN secret must contain at least 32 bytes")
	}
	urls, err := parseURLs(urlsConfig)
	if err != nil {
		return nil, err
	}
	return NewServer(h, secret, urls), nil
}

func NewServer(h host.Host, secret []byte, urls []string) *Server {
	s := &Server{secret: append([]byte(nil), secret...), urls: append([]string(nil), urls...), now: time.Now, cache: make(map[peer.ID]cacheEntry), lastByPeer: make(map[peer.ID]time.Time)}
	h.SetStreamHandler(ProtocolID, s.handle)
	return s
}

func parseURLs(config string) ([]string, error) {
	var out []string
	for _, raw := range strings.Split(config, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, scheme, err := parseTURNURL(raw)
		if err != nil || (scheme != "turn" && scheme != "turns") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
			return nil, fmt.Errorf("invalid TURN URL %q", raw)
		}
		out = append(out, raw)
	}
	if len(out) == 0 || len(out) > 4 {
		return nil, errors.New("MESH_TURN_URLS must contain 1 to 4 TURN URLs")
	}
	return out, nil
}

func parseTURNURL(raw string) (*url.URL, string, error) {
	colon := strings.IndexByte(raw, ':')
	if colon < 1 {
		return nil, "", errors.New("missing TURN URL scheme")
	}
	scheme := strings.ToLower(raw[:colon])
	u, err := url.Parse("//" + raw[colon+1:])
	return u, scheme, err
}

func (s *Server) handle(stream network.Stream) {
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
	remote := stream.Conn().RemotePeer()
	reader := bufio.NewReader(io.LimitReader(stream, maxMessageBytes+1))
	line, err := reader.ReadBytes('\n')
	// The limit is maxMessageBytes+1 so a full-size payload plus its trailing
	// newline is readable; accept the same boundary here.
	if err != nil || len(line) > maxMessageBytes+1 {
		stream.Reset()
		return
	}
	var req struct {
		Op string `json:"op"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(line)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&req) != nil || req.Op != "credentials" {
		s.writeError(stream, "invalid request")
		return
	}
	if !s.allow(remote) {
		s.writeError(stream, "rate limited")
		return
	}
	creds, err := s.credentials(remote)
	if err != nil {
		s.writeError(stream, "temporarily unavailable")
		return
	}
	resp := wireResponse{OK: true, URLs: creds.URLs, Username: creds.Username, Credential: creds.Credential, ExpiresAt: creds.ExpiresAt}
	b, _ := json.Marshal(resp)
	_, _ = stream.Write(append(b, '\n'))
}

func (s *Server) writeError(stream network.Stream, msg string) {
	b, _ := json.Marshal(wireResponse{Error: msg})
	_, _ = stream.Write(append(b, '\n'))
}

func (s *Server) allow(id peer.ID) bool {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Sub(s.globalWindow) >= time.Minute || now.Before(s.globalWindow) {
		s.globalWindow = now
		s.globalCount = 0
	}
	if s.globalCount >= globalRequestsPerMinute {
		return false
	}
	if last, ok := s.lastByPeer[id]; ok && now.Sub(last) < peerRequestInterval {
		return false
	}
	if len(s.lastByPeer) >= maxCacheEntries { // purge stale limiter keys; fail closed if still saturated
		for k, t := range s.lastByPeer {
			if now.Sub(t) > time.Minute {
				delete(s.lastByPeer, k)
			}
		}
		if len(s.lastByPeer) >= maxCacheEntries {
			return false
		}
	}
	s.globalCount++
	s.lastByPeer[id] = now
	return true
}

func (s *Server) credentials(id peer.ID) (Credentials, error) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.cache[id]; ok && now.Before(e.expires.Add(-refreshBefore)) {
		return e.credentials, nil
	}
	if e, ok := s.cache[id]; ok { // refresh in place; expiry is still usable for current callers
		delete(s.cache, id)
		_ = e
	}
	if len(s.cache) >= maxCacheEntries {
		for k, e := range s.cache {
			if !now.Before(e.expires) {
				delete(s.cache, k)
			}
		}
		if len(s.cache) >= maxCacheEntries {
			return Credentials{}, errors.New("TURN credential cache full")
		}
	}
	expires := now.Add(credentialTTL).Unix()
	username := fmt.Sprintf("%d:%s", expires, peerDigest(id))
	mac := hmac.New(sha1.New, s.secret)
	_, _ = mac.Write([]byte(username))
	creds := Credentials{URLs: append([]string(nil), s.urls...), Username: username, Credential: base64.StdEncoding.EncodeToString(mac.Sum(nil)), ExpiresAt: expires}
	s.cache[id] = cacheEntry{credentials: creds, expires: time.Unix(expires, 0)}
	return creds, nil
}

// Client fetches credentials from a single already-connected, pinned relay.
func Client(ctx context.Context, h host.Host, relay peer.ID) (Credentials, error) {
	if h == nil || relay == "" {
		return Credentials{}, errors.New("missing host or relay")
	}
	if len(h.Network().ConnsToPeer(relay)) == 0 {
		return Credentials{}, errors.New("pinned relay is not connected")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stream, err := h.NewStream(network.WithAllowLimitedConn(ctx, "TURN credentials from pinned relay"), relay, ProtocolID)
	if err != nil {
		return Credentials{}, err
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
	req, _ := json.Marshal(struct {
		Op string `json:"op"`
	}{Op: "credentials"})
	if _, err = stream.Write(append(req, '\n')); err != nil {
		return Credentials{}, err
	}
	r := bufio.NewReader(io.LimitReader(stream, maxMessageBytes+1))
	line, err := r.ReadBytes('\n')
	if err != nil {
		return Credentials{}, err
	}
	if len(line) > maxMessageBytes {
		return Credentials{}, errors.New("TURN response too large")
	}
	var resp wireResponse
	if err = json.Unmarshal(line, &resp); err != nil {
		return Credentials{}, err
	}
	if !resp.OK {
		return Credentials{}, errors.New("TURN credentials unavailable")
	}
	creds := Credentials{URLs: resp.URLs, Username: resp.Username, Credential: resp.Credential, ExpiresAt: resp.ExpiresAt}
	if err := ValidateCredentials(creds, time.Now()); err != nil {
		return Credentials{}, err
	}
	parts := strings.SplitN(creds.Username, ":", 2)
	if len(parts) != 2 || parts[1] != peerDigest(h.ID()) {
		return Credentials{}, errors.New("TURN credential is not bound to this authenticated client")
	}
	return creds, nil
}

func peerDigest(id peer.ID) string {
	digest := sha256.Sum256([]byte(id.String()))
	return base64.RawURLEncoding.EncodeToString(digest[:16])
}

// ValidateCredentials prevents an authenticated but misconfigured relay from
// directing clients to an unpinned TURN host or returning malformed credentials.
func ValidateCredentials(c Credentials, now time.Time) error {
	// Tolerate up to 5 minutes of clock skew between the relay that issued the
	// credentials and the peer validating them.
	if len(c.URLs) == 0 || len(c.URLs) > 4 || c.Username == "" || len(c.Credential) > 128 || c.ExpiresAt <= now.Unix() || c.ExpiresAt > now.Add(credentialTTL+5*time.Minute).Unix() {
		return errors.New("invalid TURN credentials")
	}
	parts := strings.SplitN(c.Username, ":", 2)
	if len(parts) != 2 {
		return errors.New("invalid TURN username")
	}
	usernameExpiry, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || usernameExpiry != c.ExpiresAt || len(parts[1]) != 22 {
		return errors.New("invalid TURN username expiry or peer digest")
	}
	password, err := base64.StdEncoding.DecodeString(c.Credential)
	if err != nil || len(password) != sha1.Size {
		return errors.New("invalid TURN REST credential")
	}
	for _, raw := range c.URLs {
		u, scheme, err := parseTURNURL(raw)
		if err != nil || (scheme != "turn" && scheme != "turns") || u.Host != "103.127.138.103:3478" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
			return errors.New("TURN URL is outside pinned relay endpoint")
		}
	}
	return nil
}
