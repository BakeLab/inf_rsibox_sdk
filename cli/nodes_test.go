package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestEnrollmentBootstrap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("command targets Linux POSIX shell")
	}
	const ticket = "bbe_placeholder_test_ticket"
	endpoint := "https://cp.example.test/api/'$(touch INJECTED)"
	for _, arch := range []string{"x86_64", "aarch64", "arm64", "unsupported", "download-failure"} {
		t.Run(arch, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, contents string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0700); err != nil {
					t.Fatal(err)
				}
			}
			write("uname", "#!/bin/sh\nprintf '%s\\n' \"$TEST_ARCH\"\n")
			write("curl", `#!/bin/sh
printf '%s\n' "$@" > "$TEST_DIR/curl.args"
cat > "$TEST_DIR/curl.stdin"
if [ "$TEST_ARCH" = download-failure ]; then exit 22; fi
while [ "$#" -gt 0 ]; do
 if [ "$1" = -o ]; then shift; output=$1; fi
 shift
done
printf '%s\n' "$output" > "$TEST_DIR/download.path"
cat > "$output" <<'UPDATER'
#!/bin/sh
printf '%s\n' "$@" > "$TEST_DIR/updater.args"
cat > "$TEST_DIR/updater.stdin"
printf '%s' "${ticket-}" > "$TEST_DIR/updater.env"
UPDATER
`)
			snippet, err := enrollmentBootstrap(endpoint, ticket)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", "-ax")
			cmd.Dir = dir
			if arch == "download-failure" {
				write("uname", "#!/bin/sh\necho x86_64\n")
			}
			cmd.Stdin = strings.NewReader(snippet)
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "TEST_DIR="+dir, "TEST_ARCH="+arch, "ticket=inherited")
			output, err := cmd.CombinedOutput()
			if strings.Contains(string(output), ticket) {
				t.Fatal("ticket leaked into shell output")
			}
			if arch == "unsupported" {
				if err == nil {
					t.Fatal("unsupported architecture accepted")
				}
				if _, err := os.Stat(filepath.Join(dir, "curl.args")); !os.IsNotExist(err) {
					t.Fatal("download attempted for unsupported architecture")
				}
				return
			}
			if arch == "download-failure" {
				if err == nil {
					t.Fatal("download failure ignored")
				}
				if _, err := os.Stat(filepath.Join(dir, "updater.args")); !os.IsNotExist(err) {
					t.Fatal("updater executed after failed download")
				}
				return
			}
			if err != nil {
				t.Fatalf("bootstrap failed: %v: %s", err, output)
			}
			read := func(name string) string {
				t.Helper()
				b, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			curlArgs, updaterArgs := read("curl.args"), read("updater.args")
			if strings.Contains(curlArgs, ticket) || strings.Contains(updaterArgs, ticket) || strings.Contains(read("updater.env"), ticket) {
				t.Fatal("ticket leaked into process arguments or environment")
			}
			if read("curl.stdin") != "header = \"Authorization: Bearer "+ticket+"\"\n" {
				t.Fatal("incorrect curl authorization input")
			}
			if read("updater.stdin") != ticket+"\n" {
				t.Fatal("incorrect updater ticket input")
			}
			suffix := "arm64"
			if arch == "x86_64" {
				suffix = "amd64"
			}
			if !strings.Contains(curlArgs, endpoint+"/v1/nodes/assets/bootstrap/bb-node-update-linux-"+suffix+"\n") {
				t.Fatal("incorrect bootstrap asset URL")
			}
			if updaterArgs != "bootstrap\n--control-url\n"+endpoint+"\n--enroll-ticket-stdin\n" {
				t.Fatalf("incorrect updater arguments: %q", updaterArgs)
			}
			if _, err := os.Stat(strings.TrimSpace(read("download.path"))); !os.IsNotExist(err) {
				t.Fatal("temporary bootstrap was not cleaned up")
			}
			if _, err := os.Stat(filepath.Join(dir, "INJECTED")); !os.IsNotExist(err) {
				t.Fatal("endpoint executed shell code")
			}
		})
	}
}

func TestEnrollmentBootstrapRejectsUnsafeResponse(t *testing.T) {
	for _, ticket := range []string{"", "bbe_", "bbe_\"injected", "bbe_foo\nheader", "bbe_$(touch injected)", "bbe_" + strings.Repeat("a", 253)} {
		if _, err := enrollmentBootstrap("https://cp.example.test", ticket); err == nil {
			t.Fatal("invalid ticket accepted")
		}
	}
	for _, endpoint := range []string{"", "file:///tmp/x", "https://user:password@cp.example.test", "https://cp.example.test?x=1", "https://cp.example.test#fragment", "https://cp.example.test\n"} {
		if _, err := enrollmentBootstrap(endpoint, "bbe_placeholder"); err == nil {
			t.Fatal("invalid endpoint accepted")
		}
	}
}
