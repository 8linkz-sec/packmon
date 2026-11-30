package main

import (
	"github.com/8linkz-sec/packmon/internal/domain"
	"github.com/8linkz-sec/packmon/internal/scanner"
)

// inventoryPackage is the common collected dependency snapshot used by both
// list-all and outdated reporting. The extra list-all fields are zero for
// outdated rows.
type inventoryPackage struct {
	Name       string
	Version    string
	Ecosystem  domain.Ecosystem
	LockFile   string
	SourceType string
	Dev        bool
	Direct     bool
	Indirect   bool
	Optional   bool
	Peer       bool
	Via        []string
	Parents    []domain.PackageParent
	SourceRefs []string
	// DeclaredVersion is the human-readable version hint next to an opaque pin.
	DeclaredVersion string
	Scope           string
	Relation        string
	Flags           string
	DockerRef       string
}

func inventoryPackageFromCollectionEntry(entry scanner.CollectedPackage) inventoryPackage {
	p := entry.Package
	return inventoryPackage{
		Name:            p.Name,
		Version:         p.Version,
		Ecosystem:       p.Ecosystem,
		LockFile:        entry.SourceFile,
		SourceType:      entry.SourceType,
		Dev:             p.Dev,
		Direct:          p.Direct,
		Indirect:        p.Indirect,
		Optional:        p.Optional,
		Peer:            p.Peer,
		Via:             append([]string(nil), p.Via...),
		Parents:         append([]domain.PackageParent(nil), p.Parents...),
		SourceRefs:      append([]string(nil), p.SourceRefs...),
		DeclaredVersion: p.DeclaredVersion,
	}
}
