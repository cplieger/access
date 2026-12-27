package access

import "strings"

// agentWord is a fixed word and the User-Agent tokens that name it.
type agentWord struct {
	word   string
	tokens []string
}

// agentBrowsers is checked in order: a browser that also sends another's token
// (Edge, Opera, Samsung Internet and Vivaldi send Chrome/, SeaMonkey sends
// Firefox/, Chromium sends Chrome/) comes before it, per MDN's "Browser
// detection using the user agent".
var agentBrowsers = []agentWord{
	{"Edge", []string{"Edg/", "EdgA/", "EdgiOS/", "Edge/"}},
	{"Opera", []string{"OPR/", "Opera/"}},
	{"Samsung Internet", []string{"SamsungBrowser/"}},
	{"Vivaldi", []string{"Vivaldi/"}},
	{"SeaMonkey", []string{"SeaMonkey/"}},
	{"Firefox", []string{"Firefox/", "FxiOS/"}},
	{"Chromium", []string{"Chromium/"}},
	{"Chrome", []string{"Chrome/", "CriOS/"}},
}

// agentPlatforms is checked in order: iOS sends "like Mac OS X" and Android
// sends "Linux".
var agentPlatforms = []agentWord{
	{"iPhone", []string{"iPhone"}},
	{"iPad", []string{"iPad"}},
	{"Android", []string{"Android"}},
	{"ChromeOS", []string{"CrOS"}},
	{"Windows", []string{"Windows"}},
	{"macOS", []string{"Macintosh", "Mac OS X"}},
	{"Linux", []string{"Linux"}},
}

// AgentLabel names the browser and platform a User-Agent value claims, in
// fixed words only: "Firefox on Linux", "Firefox", "a browser on Linux" or "a
// browser" for an agent it does not name. The answer is built from those words
// only, never from ua's text, so it is safe in a notice; ua is a claim, never
// proof.
func AgentLabel(ua string) string {
	browser := agentBrowser(ua)
	platform := agentFirst(agentPlatforms, ua)
	switch {
	case browser == "" && platform == "":
		return "a browser"
	case browser == "":
		return "a browser on " + platform
	case platform == "":
		return browser
	default:
		return browser + " on " + platform
	}
}

func agentBrowser(ua string) string {
	if b := agentFirst(agentBrowsers, ua); b != "" {
		return b
	}
	// Safari's own version is in Version/; a WebKit view sends Safari/ alone.
	if strings.Contains(ua, "Safari/") && strings.Contains(ua, "Version/") {
		return "Safari"
	}
	return ""
}

// agentFirst is the word of the first entry with a token in ua, or "".
func agentFirst(words []agentWord, ua string) string {
	for _, w := range words {
		for _, t := range w.tokens {
			if strings.Contains(ua, t) {
				return w.word
			}
		}
	}
	return ""
}
