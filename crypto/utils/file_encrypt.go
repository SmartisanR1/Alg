package utils

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/emmansun/gmsm/rand"
	"github.com/emmansun/gmsm/sm4"
)

func hexDecode(s string) ([]byte, error) {
	s = strings.TrimPrefix(s, "0x")
	s = strings.TrimPrefix(s, "0X")
	s = strings.ReplaceAll(s, " ", "")
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\r", "")
	return hex.DecodeString(s)
}

func fileAEAD(algorithm string, key []byte) (cipher.AEAD, error) {
	var (
		block cipher.Block
		err   error
	)

	switch strings.ToUpper(strings.TrimSpace(algorithm)) {
	case "", "AES-GCM":
		block, err = aes.NewCipher(key)
	case "AES-256-GCM":
		if len(key) != 32 {
			return nil, fmt.Errorf("AES-256-GCM 密钥必须为 32 字节 (当前为 %d 字节)", len(key))
		}
		block, err = aes.NewCipher(key)
	case "SM4-GCM":
		if len(key) != sm4.BlockSize {
			return nil, fmt.Errorf("SM4-GCM 密钥必须为 16 字节 (当前为 %d 字节)", len(key))
		}
		block, err = sm4.NewCipher(key)
	default:
		return nil, fmt.Errorf("不支持的文件加密算法: %s", algorithm)
	}
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func outputPath(inputPath, requestedPath string, decrypt bool) (string, error) {
	if requestedPath != "" {
		return requestedPath, nil
	}

	defaultPath := inputPath + ".enc"
	if decrypt {
		if strings.EqualFold(filepath.Ext(inputPath), ".enc") {
			defaultPath = strings.TrimSuffix(inputPath, filepath.Ext(inputPath))
		} else {
			defaultPath = inputPath + ".decrypted"
		}
		if defaultPath == "" {
			defaultPath = inputPath + ".decrypted"
		}
	}

	if _, err := os.Lstat(defaultPath); errors.Is(err, os.ErrNotExist) {
		return defaultPath, nil
	} else if err != nil {
		return "", fmt.Errorf("检查输出路径失败: %w", err)
	}

	basePath := defaultPath
	suffix := ""
	if !decrypt && strings.EqualFold(filepath.Ext(defaultPath), ".enc") {
		basePath = inputPath
		suffix = ".enc"
	}
	extension := filepath.Ext(basePath)
	name := strings.TrimSuffix(basePath, extension)
	for index := 1; ; index++ {
		candidate := fmt.Sprintf("%s (%d)%s%s", name, index, extension, suffix)
		if _, err := os.Lstat(candidate); errors.Is(err, os.ErrNotExist) {
			return candidate, nil
		} else if err != nil {
			return "", fmt.Errorf("检查输出路径失败: %w", err)
		}
	}
}

func ensureDifferentFiles(inputPath, outputPath string) error {
	inputInfo, err := os.Stat(inputPath)
	if err != nil {
		return fmt.Errorf("读取输入文件信息失败: %w", err)
	}
	outputInfo, err := os.Stat(outputPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("读取输出文件信息失败: %w", err)
	}
	if os.SameFile(inputInfo, outputInfo) {
		return fmt.Errorf("输入文件和输出文件不能是同一个文件")
	}
	return nil
}

// EncryptFile encrypts a file using AES-GCM or SM4-GCM.
func EncryptFile(req FileEncryptRequest) ToolResult {
	keyBytes, err := hexDecode(req.Key)
	if err != nil {
		return ToolResult{Error: "无效的密钥: " + err.Error()}
	}

	gcm, err := fileAEAD(req.Algorithm, keyBytes)
	if err != nil {
		return ToolResult{Error: err.Error()}
	}

	resolvedOutput, err := outputPath(req.InputPath, req.OutputPath, false)
	if err != nil {
		return ToolResult{Error: err.Error()}
	}
	if err := ensureDifferentFiles(req.InputPath, resolvedOutput); err != nil {
		return ToolResult{Error: err.Error()}
	}
	inputData, err := os.ReadFile(req.InputPath)
	if err != nil {
		return ToolResult{Error: "读取输入文件失败: " + err.Error()}
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return ToolResult{Error: "生成Nonce失败: " + err.Error()}
	}

	// Output format: nonce + ciphertext+tag
	ct := gcm.Seal(nonce, nonce, inputData, nil)

	if err := os.WriteFile(resolvedOutput, ct, 0600); err != nil {
		return ToolResult{Error: "写入输出文件失败: " + err.Error()}
	}

	return ToolResult{
		Success: true,
		Data:    fmt.Sprintf("✅ 加密完成: %s → %s (%d bytes)", req.InputPath, resolvedOutput, len(ct)),
	}
}

// DecryptFile decrypts a file using AES-GCM or SM4-GCM.
func DecryptFile(req FileDecryptRequest) ToolResult {
	keyBytes, err := hexDecode(req.Key)
	if err != nil {
		return ToolResult{Error: "无效的密钥: " + err.Error()}
	}

	gcm, err := fileAEAD(req.Algorithm, keyBytes)
	if err != nil {
		return ToolResult{Error: err.Error()}
	}

	resolvedOutput, err := outputPath(req.InputPath, req.OutputPath, true)
	if err != nil {
		return ToolResult{Error: err.Error()}
	}
	if err := ensureDifferentFiles(req.InputPath, resolvedOutput); err != nil {
		return ToolResult{Error: err.Error()}
	}
	ctData, err := os.ReadFile(req.InputPath)
	if err != nil {
		return ToolResult{Error: "读取输入文件失败: " + err.Error()}
	}

	nonceSize := gcm.NonceSize()
	if len(ctData) < nonceSize+gcm.Overhead() {
		return ToolResult{Error: "密文太短，文件可能已损坏"}
	}

	nonce, ct := ctData[:nonceSize], ctData[nonceSize:]
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return ToolResult{Error: "解密失败(密钥错误或文件损坏): " + err.Error()}
	}

	if err := os.WriteFile(resolvedOutput, pt, 0600); err != nil {
		return ToolResult{Error: "写入输出文件失败: " + err.Error()}
	}

	return ToolResult{
		Success: true,
		Data:    fmt.Sprintf("✅ 解密完成: %s → %s (%d bytes)", req.InputPath, resolvedOutput, len(pt)),
	}
}
