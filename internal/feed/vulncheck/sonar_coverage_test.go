package vulncheck

import "testing"

func TestVulnCheckCrossOriginBackupHostAllowlistBoundaries(t *testing.T) {
	t.Parallel()

	for _, host := range []string{"amazonaws.com", "backup.s3.amazonaws.com", "backup.s3.amazonaws.com.cn", " BACKUP.S3.AMAZONAWS.COM. "} {
		if err := validateCrossOriginBackupHost(host); err != nil {
			t.Errorf("validateCrossOriginBackupHost(%q) = %v, want allowed", host, err)
		}
	}
	for _, host := range []string{"amazonaws.com.attacker.example", "fakeamazonaws.com", "backup.s3.amazonaws.com.local"} {
		if err := validateCrossOriginBackupHost(host); err == nil {
			t.Errorf("validateCrossOriginBackupHost(%q) allowed spoofed host", host)
		}
	}
}
