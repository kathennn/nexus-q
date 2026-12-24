package nexusq

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Verified against the public v4.1.2 release manifest and SHA-256 checksum files on 2026-10-28.
const runtimeVersion = "4.1.2"

// runtimeBaseURL returns the base URL the native runtime and its SHA-256
// checksums are downloaded from. An override must use HTTPS, so the checksum
// file is authenticated by TLS rather than trusted from a plaintext origin;
// plain HTTP is accepted only for loopback test fixtures, mirroring the Swift
// binding.
func runtimeBaseURL() (string, error) {
	configured := os.Getenv("NEXUSQ_TEST_RUNTIME_BASE_URL")
	if configured == "" {
		return "https://github.com/lecodev-26/nexus-q/releases/download/v" + runtimeVersion + "/", nil
	}
	parsed, err := url.Parse(configured)
	if err != nil || parsed.Host == "" || !allowedRuntimeScheme(parsed) {
		return "", errors.New("NEXUSQ_TEST_RUNTIME_BASE_URL must use HTTPS (HTTP is allowed only for loopback test fixtures)")
	}
	return strings.TrimRight(configured, "/") + "/", nil
}

func allowedRuntimeScheme(parsed *url.URL) bool {
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		return true
	case "http":
		switch strings.ToLower(parsed.Hostname()) {
		case "localhost", "127.0.0.1", "::1":
			return true
		}
	}
	return false
}

type runtimeAsset struct{ asset, local string }

func resolveRuntime() string {
	if override := os.Getenv("NEXUSQ_LIBRARY"); override != "" {
		return override
	}
	asset, err := selectRuntimeAsset()
	if err != nil {
		panic(err)
	}
	cacheRoot, err := os.UserCacheDir()
	if err != nil {
		panic(fmt.Errorf("resolve user cache directory: %w", err))
	}
	cache := filepath.Join(cacheRoot, "nexusq", runtimeVersion)
	if err := os.MkdirAll(cache, 0700); err != nil {
		panic(fmt.Errorf("create runtime cache: %w", err))
	}
	library := filepath.Join(cache, asset.local)
	digestFile := library + ".sha256"
	if bytes, err := os.ReadFile(library); err == nil {
		if digest, err := os.ReadFile(digestFile); err == nil && strings.EqualFold(strings.TrimSpace(string(digest)), digestHex(bytes)) {
			return library
		}
		// Remove incomplete/corrupt cache entries before atomic replacement; os.Rename
		// does not replace an existing destination on Windows.
		_ = os.Remove(library)
		_ = os.Remove(digestFile)
	}
	baseURL, err := runtimeBaseURL()
	if err != nil {
		panic(err)
	}
	client := &http.Client{Timeout: 90 * time.Second}
	sums, err := fetch(client, baseURL+"NATIVE-RUNTIME-SHA256SUMS")
	if err != nil {
		panic(fmt.Errorf("download runtime checksums: %w", err))
	}
	expected := ""
	for _, line := range strings.Split(string(sums), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[len(fields)-1] == asset.asset {
			expected = strings.ToLower(fields[0])
			break
		}
	}
	if expected == "" {
		panic(fmt.Errorf("NEXUS-Q %s release has no checksum for %s", runtimeVersion, asset.asset))
	}
	binary, err := fetch(client, baseURL+asset.asset)
	if err != nil {
		panic(fmt.Errorf("download runtime %s: %w", asset.asset, err))
	}
	actual := digestHex(binary)
	if actual != expected {
		panic(fmt.Errorf("SHA-256 mismatch for NEXUS-Q runtime %s; refusing to load it", asset.asset))
	}
	temp, err := os.CreateTemp(cache, ".nexusq-runtime-*.download")
	if err != nil {
		panic(fmt.Errorf("create runtime temporary file: %w", err))
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if _, err = temp.Write(binary); err == nil {
		err = temp.Sync()
	}
	closeErr := temp.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		panic(fmt.Errorf("write runtime cache: %w", err))
	}
	if err = os.Chmod(tempName, 0700); err != nil {
		panic(fmt.Errorf("set runtime permissions: %w", err))
	}
	if err = os.Rename(tempName, library); err != nil {
		panic(fmt.Errorf("install runtime cache: %w", err))
	}
	if err = os.WriteFile(digestFile, []byte(actual+"\n"), 0600); err != nil {
		panic(fmt.Errorf("write runtime digest cache: %w", err))
	}
	return library
}

func selectRuntimeAsset() (runtimeAsset, error) {
	switch runtime.GOOS + "/" + runtime.GOARCH {
	case "linux/amd64":
		if _, err := os.Stat("/lib/ld-musl-x86_64.so.1"); err == nil {
			return runtimeAsset{}, errors.New("NEXUS-Q prebuilt Linux runtimes require glibc, not musl/Alpine")
		}
		return runtimeAsset{"nexusq-sdk-runtime-linux-x64.so", "libnexusq.so"}, nil
	case "linux/arm64":
		if _, err := os.Stat("/lib/ld-musl-aarch64.so.1"); err == nil {
			return runtimeAsset{}, errors.New("NEXUS-Q prebuilt Linux runtimes require glibc, not musl/Alpine")
		}
		return runtimeAsset{"nexusq-sdk-runtime-linux-arm64.so", "libnexusq.so"}, nil
	case "darwin/arm64":
		return runtimeAsset{"nexusq-sdk-runtime-macos-arm64.dylib", "libnexusq.dylib"}, nil
	case "windows/amd64":
		return runtimeAsset{"nexusq-sdk-runtime-windows-x64.dll", "nexusq.dll"}, nil
	default:
		return runtimeAsset{}, fmt.Errorf("no prebuilt NEXUS-Q runtime for %s/%s; build a compatible runtime and set NEXUSQ_LIBRARY", runtime.GOOS, runtime.GOARCH)
	}
}

func fetch(client *http.Client, url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 512<<20))
}

func digestHex(bytes []byte) string { sum := sha256.Sum256(bytes); return hex.EncodeToString(sum[:]) }
