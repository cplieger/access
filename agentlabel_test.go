package access

import (
	"strings"
	"testing"
)

// TestAgentLabel pins AgentLabel over real browsers' User-Agent values
// (RFC 9110 section 10.1.5) by MDN's "Browser detection using the user
// agent": a browser name counts only without the tokens its table says must be
// absent (Chrome sends Safari/, Chromium and Edge send Chrome/, SeaMonkey sends
// Firefox/), Safari's Version/ token is its own, and an OS is a fixed string in
// the comment, where iOS says "like Mac OS X" and Android says "Linux".
func TestAgentLabel(t *testing.T) {
	for _, tc := range []struct{ name, ua, want string }{
		{"firefox_linux", "Mozilla/5.0 (X11; Linux x86_64; rv:138.0) Gecko/20100101 Firefox/138.0", "Firefox on Linux"},
		{"firefox_ubuntu", "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:138.0) Gecko/20100101 Firefox/138.0", "Firefox on Linux"},
		{"firefox_macos", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:138.0) Gecko/20100101 Firefox/138.0", "Firefox on macOS"},
		{"firefox_windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:138.0) Gecko/20100101 Firefox/138.0", "Firefox on Windows"},
		{"firefox_android", "Mozilla/5.0 (Android 14; Mobile; rv:138.0) Gecko/138.0 Firefox/138.0", "Firefox on Android"},
		{"firefox_ios", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/138.0 Mobile/15E148 Safari/605.1.15", "Firefox on iPhone"},
		{"seamonkey", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:91.0) Gecko/20100101 Firefox/91.0 SeaMonkey/2.53.17", "SeaMonkey on Windows"},
		{"chrome_windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36", "Chrome on Windows"},
		{"chrome_macos", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36", "Chrome on macOS"},
		{"chrome_linux", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36", "Chrome on Linux"},
		{"chrome_android", "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Mobile Safari/537.36", "Chrome on Android"},
		{"chrome_android_webview", "Mozilla/5.0 (Linux; Android 10; K; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/136.0.0.0 Mobile Safari/537.36", "Chrome on Android"},
		{"chrome_chromeos", "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36", "Chrome on ChromeOS"},
		{"chrome_iphone", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/136.0.7103.56 Mobile/15E148 Safari/604.1", "Chrome on iPhone"},
		{"chrome_ipad", "Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/136.0.7103.56 Mobile/15E148 Safari/604.1", "Chrome on iPad"},
		{"chromium_linux", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Ubuntu Chromium/37.0.2062.94 Chrome/37.0.2062.94 Safari/537.36", "Chromium on Linux"},
		{"edge_windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36 Edg/136.0.0.0", "Edge on Windows"},
		{"edge_macos", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36 Edg/136.0.0.0", "Edge on macOS"},
		{"edge_android", "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Mobile Safari/537.36 EdgA/136.0.0.0", "Edge on Android"},
		{"edge_iphone", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 EdgiOS/136.0.0.0 Mobile/15E148 Safari/605.1.15", "Edge on iPhone"},
		{"edge_html", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/70.0.3538.102 Safari/537.36 Edge/18.19582", "Edge on Windows"},
		{"opera_windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36 OPR/119.0.0.0", "Opera on Windows"},
		{"opera_presto", "Opera/9.80 (X11; Linux x86_64) Presto/2.12.388 Version/12.16", "Opera on Linux"},
		{"samsung_internet", "Mozilla/5.0 (Linux; Android 14; SAMSUNG SM-S921B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/27.0 Chrome/125.0.0.0 Mobile Safari/537.36", "Samsung Internet on Android"},
		{"vivaldi_android", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Mobile Safari/537.36 Vivaldi/7.4.3691.52", "Vivaldi on Android"},
		{"safari_macos", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Safari/605.1.15", "Safari on macOS"},
		{"safari_iphone", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Mobile/15E148 Safari/604.1", "Safari on iPhone"},
		{"safari_ipad", "Mozilla/5.0 (iPad; CPU OS 18_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Mobile/15E148 Safari/604.1", "Safari on iPad"},
		{"webkit_without_version", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Safari/605.1.15", "a browser on macOS"},
		{"ios_webview", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148", "a browser on iPhone"},
		{"browser_only", "Firefox/138.0", "Firefox"},
		{"curl", "curl/8.5.0", "a browser"},
		{"go_client", "Go-http-client/1.1", "a browser"},
		{"empty", "", "a browser"},
		{"markup", "<script>alert(1)</script> Linux", "a browser on Linux"},
		{"lowercase_tokens", "mozilla/5.0 (x11; linux x86_64) firefox/138.0", "a browser"},
		{"junk", strings.Repeat("\x00\xff<>&\"'", 4096/8), "a browser"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := AgentLabel(tc.ua); got != tc.want {
				t.Errorf("AgentLabel(%q) = %q, want %q", tc.ua, got, tc.want)
			}
		})
	}
}

// FuzzAgentLabel: every answer is one of the fixed forms over the fixed
// words, whatever the input, so no byte a client chose reaches a notice (the
// security standard's rule 10.7).
func FuzzAgentLabel(f *testing.F) {
	browsers := []string{"Edge", "Opera", "Samsung Internet", "Vivaldi", "SeaMonkey", "Firefox", "Chromium", "Chrome", "Safari"}
	platforms := []string{"iPhone", "iPad", "Android", "ChromeOS", "Windows", "macOS", "Linux"}
	allowed := map[string]bool{"a browser": true}
	for _, p := range platforms {
		allowed["a browser on "+p] = true
	}
	for _, b := range browsers {
		allowed[b] = true
		for _, p := range platforms {
			allowed[b+" on "+p] = true
		}
	}
	for _, s := range []string{
		"", "curl/8.5.0", "Firefox/1 Linux", "Edg/ Chrome/ iPhone Android", "Safari/ Version/ Macintosh",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) CriOS/1 Safari/604.1", "\xff\x00 OPR/ CrOS",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, ua string) {
		if got := AgentLabel(ua); !allowed[got] {
			t.Errorf("AgentLabel(%q) = %q, outside the fixed vocabulary", ua, got)
		}
	})
}
