package protocol

import (
	"context"
	"testing"

	store "github.com/nicabreon/meshsage/pkg/storage"
	"github.com/stretchr/testify/require"
)

// Group aliases are registered under the creator's peer ID, so a reverse
// lookup for the creator could return the group's alias. isGroupAlias lets
// ReverseResolveAlias reject such answers (seen on device: a group member saw
// the creator labelled with the group name).
func TestIsGroupAliasRecognisesKnownGroups(t *testing.T) {
	regressionDB(t)
	require.NoError(t, store.SaveGroupMetadata(store.GroupMetadata{
		GroupID: "group_test", GroupAlias: "@tes-grup", CreatorID: "creator", GroupType: "SECURE",
	}))
	ctx := context.Background()
	require.True(t, isGroupAlias(ctx, nil, "@tes-grup"))
	require.True(t, isGroupAlias(ctx, nil, "tes-grup"), "alias without @ must match too")
	require.False(t, isGroupAlias(ctx, nil, "@alice"))
}
