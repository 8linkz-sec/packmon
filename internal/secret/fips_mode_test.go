package secret

import (
	"context"
	"flag"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const fipsOnlyChildEnv = "PACKMON_TEST_FIELD_ENCRYPTOR_FIPS_CHILD"

func TestFieldEncryptorFailsClosedInFIPSOnlyMode(t *testing.T) {
	if os.Getenv(fipsOnlyChildEnv) == "1" {
		encryptor, err := NewFieldEncryptor("fips-only-test-key")
		if encryptor != nil || err == nil || !strings.Contains(err.Error(), "secret: new GCM:") {
			t.Fatalf("NewFieldEncryptor in FIPS-only mode = %+v, %v; want nil and GCM error", encryptor, err)
		}
		return
	}

	// FIPS-only mode is selected at process startup, so exercise it in a child.
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	args := []string{"-test.run=^TestFieldEncryptorFailsClosedInFIPSOnlyMode$"}
	// Share the test runner's coverage directory so it includes the FIPS child.
	if coverDir := flag.Lookup("test.gocoverdir"); coverDir != nil && coverDir.Value.String() != "" {
		args = append(args, "-test.gocoverdir="+coverDir.Value.String())
	}
	// #nosec G204 G702 -- run this test binary with a fixed selector, without a shell.
	command := exec.CommandContext(ctx, os.Args[0], args...)
	command.Env = append(os.Environ(), "GODEBUG=fips140=only", fipsOnlyChildEnv+"=1")
	output, err := command.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("FIPS-only child did not finish: %v", ctx.Err())
	}
	if err != nil {
		t.Fatalf("FIPS-only child failed: %v\n%s", err, output)
	}
}
