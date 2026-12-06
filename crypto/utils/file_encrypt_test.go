package utils

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileEncryptDecryptRoundTrip(t *testing.T) {
	tests := []struct {
		name      string
		algorithm string
		key       []byte
	}{
		{name: "AES-256-GCM", algorithm: "AES-256-GCM", key: bytes.Repeat([]byte{0x42}, 32)},
		{name: "legacy AES-GCM", key: bytes.Repeat([]byte{0x24}, 16)},
		{name: "SM4-GCM", algorithm: "SM4-GCM", key: bytes.Repeat([]byte{0x16}, 16)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			inputPath := filepath.Join(dir, "payload.bin")
			plainText := []byte("file encryption round trip")
			if err := os.WriteFile(inputPath, plainText, 0600); err != nil {
				t.Fatal(err)
			}

			key := strings.ToUpper(hex.EncodeToString(tt.key))
			encrypted := EncryptFile(FileEncryptRequest{
				InputPath: inputPath,
				Key:       key,
				Algorithm: tt.algorithm,
			})
			if !encrypted.Success {
				t.Fatalf("EncryptFile failed: %s", encrypted.Error)
			}

			encryptedPath := inputPath + ".enc"
			decryptedPath, err := outputPath(encryptedPath, "", true)
			if err != nil {
				t.Fatal(err)
			}
			decrypted := DecryptFile(FileDecryptRequest{
				InputPath: encryptedPath,
				Key:       key,
				Algorithm: tt.algorithm,
			})
			if !decrypted.Success {
				t.Fatalf("DecryptFile failed: %s", decrypted.Error)
			}

			got, err := os.ReadFile(decryptedPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, plainText) {
				t.Fatalf("decrypted content mismatch: got %q, want %q", got, plainText)
			}
		})
	}
}

func TestFileEncryptionDoesNotOverwriteInput(t *testing.T) {
	inputPath := filepath.Join(t.TempDir(), "payload.bin")
	content := []byte("preserve this file")
	if err := os.WriteFile(inputPath, content, 0600); err != nil {
		t.Fatal(err)
	}

	result := EncryptFile(FileEncryptRequest{
		InputPath:  inputPath,
		OutputPath: inputPath,
		Key:        strings.Repeat("11", 32),
		Algorithm:  "AES-256-GCM",
	})
	if result.Success || !strings.Contains(result.Error, "不能是同一个文件") {
		t.Fatalf("expected same-file error, got success=%v error=%q", result.Success, result.Error)
	}

	got, err := os.ReadFile(inputPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("input file was modified: got %q, want %q", got, content)
	}
}

func TestFileAEADRejectsInvalidAlgorithmAndKeyLength(t *testing.T) {
	tests := []struct {
		name      string
		algorithm string
		key       []byte
	}{
		{name: "unknown algorithm", algorithm: "UNKNOWN", key: make([]byte, 32)},
		{name: "short AES-256 key", algorithm: "AES-256-GCM", key: make([]byte, 16)},
		{name: "short SM4 key", algorithm: "SM4-GCM", key: make([]byte, 32)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := fileAEAD(tt.algorithm, tt.key); err == nil {
				t.Fatal("expected invalid algorithm or key length error")
			}
		})
	}
}

func TestOutputPathAvoidsExistingFiles(t *testing.T) {
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "payload.bin")
	if err := os.WriteFile(inputPath, []byte("input"), 0600); err != nil {
		t.Fatal(err)
	}

	firstPath, err := outputPath(inputPath, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(firstPath, []byte("existing output"), 0600); err != nil {
		t.Fatal(err)
	}

	nextPath, err := outputPath(inputPath, "", false)
	if err != nil {
		t.Fatal(err)
	}
	wantPath := filepath.Join(dir, "payload (1).bin.enc")
	if nextPath != wantPath {
		t.Fatalf("outputPath() = %q, want %q", nextPath, wantPath)
	}
}
