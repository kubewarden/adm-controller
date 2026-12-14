package main

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRootCommandRejectsClusterAndNamespaceTogether(t *testing.T) {
	cmd := NewRootCommand()
	cmd.SetArgs([]string{"--cluster", "--namespace", "default"})

	err := cmd.Execute()

	require.ErrorContains(t, err, "if any flags in the group [namespace cluster] are set none of the others can be")
}
