package distrotrust

import (
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"testing"
)

func TestLoadAndVerify(t *testing.T) {
	content := []byte("fake binary contents")
	sum := md5.Sum(content)
	text := fmt.Sprintf("%s  usr/bin/fakebin\n%s  usr/share/doc/fake/copyright\n",
		hex.EncodeToString(sum[:]), hex.EncodeToString(sum[:]))
	trust := LoadFromText(text)
	if trust.Len() != 2 {
		t.Fatalf("len=%d", trust.Len())
	}
	if !trust.IsVerified("/usr/bin/fakebin", content) {
		t.Fatal("expected verified")
	}
	if trust.IsVerified("/usr/bin/fakebin", []byte("tampered")) {
		t.Fatal("tampered content must not verify")
	}
	if !trust.IsOwned("/usr/share/doc/fake/copyright") {
		t.Fatal("expected owned")
	}
	if trust.IsOwned("/home/user/bin/fakebin") {
		t.Fatal("unowned path reported owned")
	}
}

func TestLoadDPKGRealSystem(t *testing.T) {
	trust := LoadDPKG("/var/lib/dpkg/info")
	if trust.loaded && trust.Len() == 0 {
		// On a dpkg system the database should be populated; on others this
		// test simply exercises the missing-directory path.
		t.Log("dpkg database empty or absent (non-dpkg system?)")
	}
	var nilTrust *Trust
	if nilTrust.IsVerified("/usr/bin/x", []byte("x")) {
		t.Fatal("nil trust must not verify")
	}
}
