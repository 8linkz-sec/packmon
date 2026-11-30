// Command mergecoverage combines the untagged and tagged Go coverage profiles
// before Sonar imports them. A zero-hit block in one run must not erase a hit
// from the other run.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var coverageLocation = regexp.MustCompile(`^.+:[0-9]+\.[0-9]+,[0-9]+\.[0-9]+$`)

type coverageBlock struct {
	statements int64
	hits       int64
}

type coverageProfile struct {
	mode   string
	blocks map[string]coverageBlock
	files  map[string]map[string]struct{}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

func run(args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("mergecoverage", flag.ContinueOnError)
	flags.SetOutput(stderr)
	unit := flags.String("unit", "", "untagged Go coverage profile")
	tagged := flags.String("tagged", "", "tagged Go coverage profile")
	output := flags.String("output", "", "merged coverage profile")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *unit == "" || *tagged == "" || *output == "" || flags.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "mergecoverage requires -unit, -tagged, and -output")
		return 2
	}
	if err := mergeProfiles(*unit, *tagged, *output); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func mergeProfiles(unitPath, taggedPath, outputPath string) error {
	unit, err := readProfile(unitPath)
	if err != nil {
		return fmt.Errorf("untagged profile: %w", err)
	}
	tagged, err := readProfile(taggedPath)
	if err != nil {
		return fmt.Errorf("tagged profile: %w", err)
	}
	if unit.mode != tagged.mode {
		return fmt.Errorf("coverage mode mismatch: %q and %q", unit.mode, tagged.mode)
	}
	if err := mergeBlocks(&unit, tagged); err != nil {
		return err
	}
	return writeProfile(outputPath, unit)
}

func readProfile(path string) (coverageProfile, error) {
	file, err := os.Open(path) // #nosec G304 -- CI passes paths of locally generated coverage artifacts.
	if err != nil {
		return coverageProfile{}, fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { _ = file.Close() }()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 4<<20)
	if !scanner.Scan() {
		return coverageProfile{}, errors.New("missing coverage mode")
	}
	mode := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "mode: "))
	if scanner.Text() != "mode: "+mode || (mode != "set" && mode != "count" && mode != "atomic") {
		return coverageProfile{}, fmt.Errorf("invalid coverage mode %q", scanner.Text())
	}
	profile := coverageProfile{mode: mode, blocks: make(map[string]coverageBlock), files: make(map[string]map[string]struct{})}
	for lineNumber := 2; scanner.Scan(); lineNumber++ {
		location, block, err := parseBlock(scanner.Text(), mode)
		if err != nil {
			return coverageProfile{}, fmt.Errorf("line %d: %w", lineNumber, err)
		}
		if original, exists := profile.blocks[location]; exists {
			block, err = mergeBlock(mode, location, original, block)
			if err != nil {
				return coverageProfile{}, fmt.Errorf("line %d: %w", lineNumber, err)
			}
		}
		profile.blocks[location] = block
		fileName := location[:strings.LastIndexByte(location, ':')]
		if profile.files[fileName] == nil {
			profile.files[fileName] = make(map[string]struct{})
		}
		profile.files[fileName][location] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		return coverageProfile{}, fmt.Errorf("read profile: %w", err)
	}
	if len(profile.blocks) == 0 {
		return coverageProfile{}, errors.New("coverage profile has no blocks")
	}
	return profile, nil
}

func parseBlock(line, mode string) (string, coverageBlock, error) {
	fields := strings.Fields(line)
	if len(fields) != 3 || !coverageLocation.MatchString(fields[0]) {
		return "", coverageBlock{}, fmt.Errorf("invalid coverage block %q", line)
	}
	statements, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || statements < 0 {
		return "", coverageBlock{}, fmt.Errorf("invalid statement count in %q", line)
	}
	hits, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil || hits < 0 || (mode == "set" && hits > 1) {
		return "", coverageBlock{}, fmt.Errorf("invalid hit count in %q", line)
	}
	return fields[0], coverageBlock{statements, hits}, nil
}

func mergeBlocks(unit *coverageProfile, tagged coverageProfile) error {
	if err := verifyBlockLayouts(*unit, tagged); err != nil {
		return err
	}
	for location, block := range tagged.blocks {
		original, exists := unit.blocks[location]
		if !exists {
			unit.blocks[location] = block
			continue
		}
		merged, err := mergeBlock(unit.mode, location, original, block)
		if err != nil {
			return err
		}
		unit.blocks[location] = merged
	}
	return nil
}

func verifyBlockLayouts(unit, tagged coverageProfile) error {
	for fileName, taggedLocations := range tagged.files {
		unitLocations, common := unit.files[fileName]
		if !common {
			continue
		}
		if len(unitLocations) != len(taggedLocations) {
			return fmt.Errorf("coverage block layout differs for %s", fileName)
		}
		for location := range taggedLocations {
			if _, exists := unitLocations[location]; !exists {
				return fmt.Errorf("coverage block layout differs for %s", fileName)
			}
		}
	}
	return nil
}

func mergeBlock(mode, location string, original, tagged coverageBlock) (coverageBlock, error) {
	if original.statements != tagged.statements {
		return coverageBlock{}, fmt.Errorf("coverage statement count differs for %s", location)
	}
	if mode == "set" {
		original.hits = max(original.hits, tagged.hits)
		return original, nil
	}
	if original.hits > math.MaxInt64-tagged.hits {
		return coverageBlock{}, fmt.Errorf("coverage hit count overflows for %s", location)
	}
	original.hits += tagged.hits
	return original, nil
}

func writeProfile(path string, profile coverageProfile) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".packmon-coverage-*.out")
	if err != nil {
		return fmt.Errorf("create merged coverage profile: %w", err)
	}
	defer func() { _ = os.Remove(file.Name()) }()
	writer := bufio.NewWriter(file)
	if _, err := fmt.Fprintf(writer, "mode: %s\n", profile.mode); err != nil {
		_ = file.Close()
		return err
	}
	locations := make([]string, 0, len(profile.blocks))
	for location := range profile.blocks {
		locations = append(locations, location)
	}
	slices.Sort(locations)
	for _, location := range locations {
		block := profile.blocks[location]
		if _, err := fmt.Fprintf(writer, "%s %d %d\n", location, block.statements, block.hits); err != nil {
			_ = file.Close()
			return err
		}
	}
	if err := writer.Flush(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Chmod(0o644); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return fmt.Errorf("publish merged coverage profile: %w", err)
	}
	return nil
}
