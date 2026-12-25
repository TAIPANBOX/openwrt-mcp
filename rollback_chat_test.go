package main

// What the owner reads of a rollback in the router's chat, and the address the bot speaks to.

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An approved uci_apply runs under a timer, and the card and the answer in the chat say so.
func TestTheChatSaysAnApprovedApplyIsOnATimer(t *testing.T) {
	r := newBotRig(t, "")
	r.bind()
	id := r.holdPortForward()
	card := r.cardOf(id)
	got := r.approveInChat(id, apPIN+" "+r.code(time.Now()))
	var deadline time.Time
	r.s.mu.Lock()
	for _, p := range r.s.pending {
		deadline = p.Deadline
	}
	r.s.mu.Unlock()
	want := deadline.UTC().Format("2006-01-02 15:04:05") + " UTC"
	if !strings.Contains(got, "rollback timer") || !strings.Contains(got, "in 5 min") || !strings.Contains(got, want) {
		t.Errorf("the answer does not say the timer and its end %s: %q", want, got)
	}
	waitFor(t, "the card to say the timer", 10*time.Second, func() bool {
		for _, m := range r.tg.sentTo(testOwner) {
			if m.ID == card.ID {
				return m.Edited && strings.Contains(m.Text, "rollback timer") && strings.Contains(m.Text, want)
			}
		}
		return false
	})
	st := r.status(id)
	if st.Status != "applied" {
		t.Fatalf("status %s", st.Status)
	}
}

// The owner is told in the chat when a change is rolled back, and when a rollback fails, even if
// Telegram did not answer at that moment.
func TestTheOwnerIsToldOfARollback(t *testing.T) {
	fastRetries(t)
	r := newBotRig(t, "")
	r.bind()
	id := r.holdPortForward()
	r.cardOf(id)
	r.approveInChat(id, apPIN+" "+r.code(time.Now()))
	r.s.mu.Lock()
	var token string
	for k := range r.s.pending {
		token = k
	}
	r.s.mu.Unlock()
	n := len(r.tg.sentTo(testOwner))
	r.s.rollback(token, "timeout")
	r.waitText(testOwner, n, "was rolled back")
}

// A callback on a long card of non-Latin text is within Telegram's limit of characters, and counts.
func TestATapOnALongNonLatinCardIsRead(t *testing.T) {
	text := strings.Repeat("Ж", 3000) // 6000 bytes, 3000 characters
	raw, _ := json.Marshal([]map[string]any{{"update_id": 1, "callback_query": map[string]any{
		"id": "c", "data": "a:ABCDE:0000000000000000", "from": map[string]any{"id": 1},
		"message": map[string]any{"message_id": 2, "text": text, "chat": map[string]any{"id": 1, "type": "private"}}}}})
	ups, err := decodeUpdates(raw)
	if err != nil || len(ups) != 1 || ups[0].Bad {
		t.Fatalf("a tap on a long card is dropped: %+v (%v)", ups, err)
	}
	if long := strings.Repeat("a", 4097); checkUpdate(tgUpdate{UpdateID: 1, Message: &tgMessage{MessageID: 1, Text: long,
		Chat: tgChat{ID: 1, Type: "private"}}}) {
		t.Error("a message over 4096 characters is read")
	}
}

func writeCAFile(t *testing.T, ca testCA) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (r *botRig) setServer(lines string) {
	r.t.Helper()
	b, _ := os.ReadFile(r.cfgFile)
	body := strings.Replace(string(b), "config server\n", "config server\n"+lines, 1)
	if err := os.WriteFile(r.cfgFile, []byte(body), 0o600); err != nil {
		r.t.Fatal(err)
	}
	later := time.Now().Add(2 * time.Second)
	os.Chtimes(r.cfgFile, later, later)
}

// A Bot API of the operator's own: its name in the certificate, signed by the CA of the file the
// config names, and by no other CA.
func TestTheBotSpeaksToTheConfiguredBotAPIOnly(t *testing.T) {
	for name, signedByNamed := range map[string]bool{"signed by the named CA": true, "signed by another CA": false} {
		t.Run(name, func(t *testing.T) {
			r := newBotRig(t, "")
			ca := newTestCA(t, "lab relay CA")
			file := writeCAFile(t, ca)
			signer := ca
			if !signedByNamed {
				signer = r.ca // a certificate the system pool of a test trusts, not the named one
			}
			relay := newTGStandIn(t, signer.leaf(t, "relay.lab"))
			r.pipe.target.Store(relay.addr())
			r.tg = relay
			r.setServer("\toption bot_api 'https://relay.lab:8793'\n\toption bot_api_ca '" + file + "'\n")
			r.ownerBot(testBotToken+"\n", "set")
			if signedByNamed {
				waitFor(t, "the bot to reach the relay", 15*time.Second, func() bool {
					return ownerBotStatusOf(r.state).Bot == "router_test_bot"
				})
				return
			}
			waitFor(t, "the failed check to be said", 15*time.Second, func() bool {
				return ownerBotStatusOf(r.state).Failure == "tls"
			})
			if n := relay.callCount(); n != 0 {
				t.Errorf("%d calls reached a server whose certificate did not pass", n)
			}
		})
	}
}

// The listener dials the address the helper names, and nothing when the helper does not answer.
func TestTheListenerDialsTheBotAPIItsHelperNames(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			c.Close()
		}
	}()
	r := newApRig(t, "")
	b, _ := os.ReadFile(r.cfgFile)
	os.WriteFile(r.cfgFile, []byte(strings.Replace(string(b), "config server\n",
		"config server\n\toption bot_api 'https://"+ln.Addr().String()+"'\n", 1)), 0o600)
	r.s = r.start()
	hc := &helperClient{path: startHelper(t, r.s, os.Getuid())}
	rel := newTelegramRelay(os.Getuid())
	rel.target = hc.botAPIAddr
	c, err := rel.dial(context.Background())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	c.Close()
	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("the listener did not dial the configured Bot API")
	}
	rel.target = func() (string, error) { return "", fmt.Errorf("the helper is not answering") }
	if c, err := rel.dial(context.Background()); err == nil {
		c.Close()
		t.Fatal("dialled with no address from the helper")
	}
}

// A bot_api that is not a plain https address, or a CA file that does not hold a certificate, stops
// the configuration from loading, with the option named.
func TestABadBotAPIStopsTheConfig(t *testing.T) {
	dir := t.TempDir()
	good := writeCAFile(t, newTestCA(t, "x"))
	bad := filepath.Join(dir, "bad.pem")
	os.WriteFile(bad, []byte("not a certificate"), 0o600)
	loose := writeCAFile(t, newTestCA(t, "y"))
	if err := os.Chmod(loose, 0o620); err != nil {
		t.Fatal(err)
	}
	load := func(lines string) error {
		p := filepath.Join(dir, "config")
		os.WriteFile(p, []byte("config server\n"+lines), 0o600)
		_, err := LoadConfig(p)
		return err
	}
	for _, v := range []string{"http://relay.lab", "relay.lab:443", "https://", "https://user@relay.lab",
		"https://relay.lab/bot", "https://relay.lab?x=1", "https://relay.lab#f", "https://relay.lab:0",
		"https://relay.lab:70000", "https://re_lay.lab", "ftp://relay.lab"} {
		if err := load("\toption bot_api '" + v + "'\n"); err == nil || !strings.Contains(err.Error(), "bot_api") {
			t.Errorf("bot_api %q: %v", v, err)
		}
	}
	for name, lines := range map[string]string{
		"missing CA file":     "\toption bot_api 'https://relay.lab'\n\toption bot_api_ca '" + dir + "/nope.pem'\n",
		"CA with no cert":     "\toption bot_api 'https://relay.lab'\n\toption bot_api_ca '" + bad + "'\n",
		"CA with no bot_api":  "\toption bot_api_ca '" + good + "'\n",
		"CA others can write": "\toption bot_api 'https://relay.lab'\n\toption bot_api_ca '" + loose + "'\n",
		"relative CA path":    "\toption bot_api 'https://relay.lab'\n\toption bot_api_ca 'ca.pem'\n",
	} {
		if err := load(lines); err == nil || !strings.Contains(err.Error(), "bot_api") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, v := range []string{"https://relay.lab", "https://relay.lab:8793/", "https://192.0.2.1:8793", "https://[fd00::1]:8793"} {
		if err := load("\toption bot_api '" + v + "'\n\toption bot_api_ca '" + good + "'\n"); err != nil {
			t.Errorf("bot_api %q: %v", v, err)
		}
	}
}

// No client points the bot's traffic, and with it the owner's PIN and code, elsewhere.
func TestUCIApplyNeverMovesTheBotAPI(t *testing.T) {
	r := newRollbackRig(t)
	os.WriteFile(filepath.Join(r.cfgDir, "openwrt-mcp"), []byte("config server\n"), 0o600)
	s := r.server(t)
	for _, opt := range []string{"bot_api", "bot_api_ca"} {
		_, _, err := s.uciApply(context.Background(), uciApplyIn{Changes: []UCIChange{
			{Config: "openwrt-mcp", Section: "@server[0]", Option: opt, Value: "https://elsewhere"}}})
		if err == nil || !strings.Contains(err.Error(), "refused") {
			t.Errorf("%s: %v", opt, err)
		}
	}
}
