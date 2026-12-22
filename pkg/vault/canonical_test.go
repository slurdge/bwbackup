package vault

import "testing"

func TestValidURIChecksum(t *testing.T) {
	const sum = "EAaArVRs5qV39C9S3zO0z9ynVoWeZkuNfeMpsVDQnOk=" // from the tests of Bitwarden's SDK
	if !ValidURIChecksum("https://example.com", sum) {
		t.Error("a valid checksum was refused")
	}
	if ValidURIChecksum("https://example.org", sum) || ValidURIChecksum("https://example.com", "") {
		t.Error("an invalid checksum was accepted")
	}
}
