//go:build windows

package planter

type owner struct{}

func ownerOf(string) *owner { return nil }

func (*owner) give(string) {}
