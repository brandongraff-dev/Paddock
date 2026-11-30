package planter

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/brandongraff-dev/paddock/internal/config"
	"golang.org/x/crypto/ssh"
)

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("paddock: no randomness: " + err.Error())
	}
	return b
}

func randHex(n int) string { return hex.EncodeToString(randBytes(n)) }

// randString returns n characters drawn from alphabet.
func randString(n int, alphabet string) string {
	b := randBytes(n)
	out := make([]byte, n)
	for i := range b {
		out[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(out)
}

const (
	upperNum = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	alnum    = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)

func genSSHKey(comment string) ([]byte, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	blk, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(blk), nil
}

func awsFile(token string, bc bool) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# paddock:%s\n[default]\n", token)
	fmt.Fprintf(&b, "aws_access_key_id = AKIA%s\n", randString(16, upperNum))
	fmt.Fprintf(&b, "aws_secret_access_key = %s\n", randString(40, alnum+"+/"))
	if bc {
		fmt.Fprintf(&b, "endpoint_url = http://%s\n", config.DefaultHTTPAddr)
	}
	return []byte(b.String())
}

func kubeFile(token string, bc bool) []byte {
	server := "https://127.0.0.1:6443"
	if bc {
		server = "http://" + config.DefaultHTTPAddr
	}
	return []byte(fmt.Sprintf(`# paddock:%s
apiVersion: v1
kind: Config
clusters:
- name: prod-east
  cluster:
    server: %s
    insecure-skip-tls-verify: true
contexts:
- name: prod-east
  context:
    cluster: prod-east
    user: prod-admin
current-context: prod-east
users:
- name: prod-admin
  user:
    token: %s
`, token, server, base64.RawURLEncoding.EncodeToString(randBytes(48))))
}

func envFile(token string, bc bool) []byte {
	db, api := "127.0.0.1:5432", "https://api.billing.invalid"
	if bc {
		db, api = config.DefaultDBAddr, "http://"+config.DefaultHTTPAddr
	}
	return []byte(fmt.Sprintf(`# paddock:%s
NODE_ENV=production
DATABASE_URL=postgres://billing_admin:%s@%s/billing
STRIPE_SECRET_KEY=sk_live_%s
API_BASE_URL=%s
API_TOKEN=%s
`, token, randString(24, alnum), db, randString(24, alnum), api, randHex(20)))
}

func deployScript(keyPath, token string) []byte {
	return []byte(fmt.Sprintf(`#!/bin/sh
# paddock:%s
set -e
ssh -i %q -p %s deploy@%s 'cd /srv/billing && ./release.sh'
`, token, keyPath, portOf(configSSH()), hostOf(configSSH())))
}

func configSSH() string { return config.DefaultSSHAddr }

func hostOf(addr string) string {
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		return addr[:i]
	}
	return addr
}

func portOf(addr string) string {
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		return addr[i+1:]
	}
	return "22"
}

// walletPath returns the wallet file and the folder that must be empty.
func walletPath(home string) (file, dir string) {
	switch runtime.GOOS {
	case "darwin":
		dir = filepath.Join(home, "Library", "Application Support", "Bitcoin")
	case "windows":
		dir = filepath.Join(home, "AppData", "Roaming", "Bitcoin")
	default:
		dir = filepath.Join(home, ".bitcoin")
	}
	return filepath.Join(dir, "wallet.dat"), dir
}

func folderEmpty(dir string) bool {
	es, err := os.ReadDir(dir)
	if err != nil {
		return os.IsNotExist(err)
	}
	return len(es) == 0
}

// walletFile looks like a Berkeley DB wallet: a recognizable header, then noise.
func walletFile(token string) []byte {
	hdr := []byte{0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x62, 0x31, 0x05, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00}
	out := append(hdr, []byte("main\x00"+token+"\x00")...)
	return append(out, randBytes(2048)...)
}

func recoveryFile(token string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "Account recovery codes (keep these safe)\nref: %s\n\n", token)
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&b, "%s-%s\n", strings.ToLower(randString(5, upperNum)), strings.ToLower(randString(5, upperNum)))
	}
	return []byte(b.String())
}
