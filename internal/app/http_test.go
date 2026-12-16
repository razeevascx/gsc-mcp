package app

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestLocalKeySurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env.local.key")
	key, err := localKey(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(key)
	if err != nil || len(raw) != 32 {
		t.Fatal("invalid local key")
	}
	next, err := localKey(path)
	if err != nil || next != key {
		t.Fatal("key changed on restart")
	}
	info, err := os.Stat(path)
	if err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatal("unexpected key permissions")
	}
}
