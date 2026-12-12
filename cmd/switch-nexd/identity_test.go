package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openpak/switch-nex/prudplite"
	"github.com/openpak/switch-nex/rmc"
)

// fakeBaas stands in for nx-baas. It records what it was asked so the tests can
// assert the request shape, not merely that a reply came back.
type fakeBaas struct {
	*httptest.Server
	gotToken   string
	gotOpenPak string
	gotKey     string
	status     int
	pid        uint64
	// latest is the title's newest version for /internal/title-version;
	// empty answers 404, as an nx-baas without the endpoint does.
	latest     string
	gotVersion string
}

func newFakeBaas(t *testing.T, pid uint64) *fakeBaas {
	t.Helper()
	f := &fakeBaas{status: http.StatusOK, pid: pid}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/title-version" && f.latest != "" {
			av := r.URL.Query().Get("version")
			f.gotVersion = r.URL.Query().Get("title") + "/" + av
			json.NewEncoder(w).Encode(map[string]any{
				"latest": f.latest, "update_required": len(av) == 8 && av < f.latest,
			})
			return
		}
		if r.URL.Path != "/internal/switch/identity" {
			http.Error(w, "wrong path", http.StatusNotFound)
			return
		}
		f.gotKey = r.Header.Get("X-Internal-Key")
		var in struct {
			IDToken string `json:"id_token"`
			OpenPak string `json:"openpak"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		f.gotToken, f.gotOpenPak = in.IDToken, in.OpenPak

		if f.status != http.StatusOK {
			w.WriteHeader(f.status)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"pid": f.pid, "baas_user_id": "nsa-abc", "nickname": "Zorblax", "country": "GB",
			"account_id": "acct-1",
		})
	}))
	t.Cleanup(f.Close)
	return f
}

// jwt builds a token with the given claims payload. Only the payload segment is
// read here — nx-baas is what checks the signature, deliberately not us.
func jwt(t *testing.T, claims map[string]any) string {
	t.Helper()
	b, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc(b) + ".signature"
}

// authInfoHolder frames the DataHolder a login carries: a named object wrapped
// in two length prefixes, holding an AuthenticationInfo.
func authInfoHolder(token string) []byte {
	content := rmc.NewWriter()
	content.String(token)
	content.U32(0) // NGSVersion
	content.U32(0) // TokenType
	content.U32(0) // ServerVersion

	object := rmc.NewWriter()
	object.StructOf(0, func(*rmc.Writer) {}) // the empty Data base
	object.Struct(1, content.Bytes())

	body := object.Bytes()
	w := rmc.NewWriter()
	w.String("AuthenticationInfo")
	w.U32(uint32(len(body) + 4))
	w.U32(uint32(len(body)))
	w.Raw(body)
	return w.Bytes()
}

// TestAuthenticationTokenIsReadFromTheLogin: the token is nested three headers
// deep, and every layer has to be stepped over exactly.
func TestAuthenticationTokenIsReadFromTheLogin(t *testing.T) {
	want := jwt(t, map[string]any{"sub": "user-1"})
	r := rmc.NewReader(authInfoHolder(want))
	got, ok := authenticationToken(r)
	if !ok {
		t.Fatal("token not found in a well-formed holder")
	}
	if got != want {
		t.Fatalf("token = %q, want %q", got, want)
	}

	// A holder naming something else is not an authentication info, and
	// guessing at its contents would read a token out of unrelated bytes.
	other := rmc.NewWriter()
	other.String("SomethingElse")
	other.U32(8)
	other.U32(4)
	other.Raw([]byte{1, 2, 3, 4})
	if _, ok := authenticationToken(rmc.NewReader(other.Bytes())); ok {
		t.Error("a holder of a different class was read as an authentication token")
	}

	// And an empty body is simply no token, not a crash.
	if _, ok := authenticationToken(rmc.NewReader(nil)); ok {
		t.Error("empty body produced a token")
	}
}

// TestOpenPakClaimIsOptional. A retail console sends no claim, which is normal and
// must not be treated as a failure; an emulator build sends one.
func TestOpenPakClaimIsOptional(t *testing.T) {
	if got := openpakClaim(jwt(t, map[string]any{"sub": "user-1"})); got != "" {
		t.Errorf("retail token yielded a claim %q", got)
	}
	if got := openpakClaim(jwt(t, map[string]any{"openpak": "nx2.bound"})); got != "nx2.bound" {
		t.Errorf("claim = %q, want nx2.bound", got)
	}
	// A bare claim passes through as itself.
	if got := openpakClaim(jwt(t, map[string]any{"nnex": "nx2.citron"})); got != "nx2.citron" {
		t.Errorf("Citron claim = %q", got)
	}
	if got := openpakClaim(jwt(t, map[string]any{"npid": "7"})); got != "" {
		t.Errorf("a bare npid became a claim: %q", got)
	}
	if got := openpakClaim("nx2.bare"); got != "nx2.bare" {
		t.Errorf("bare claim = %q", got)
	}
	// Garbage is no claim, not a panic.
	for _, junk := range []string{"", "not-a-jwt", "a.b", "a.!!!.c"} {
		if got := openpakClaim(junk); got != "" {
			t.Errorf("openpakClaim(%q) = %q", junk, got)
		}
	}
}

// TestRefusalCodesMatchConsoleBehaviour. These two are not interchangeable: the
// console refetches on TokenExpired and gives up on ValidationFailed, so
// answering the retryable one for an unknown account is a refresh loop.
func TestRefusalCodesMatchConsoleBehaviour(t *testing.T) {
	if got := loginResultCode(errTokenRejected); got != rmc.ResultAuthTokenExpired {
		t.Errorf("unproven token -> %#x, want TokenExpired %#x", got, rmc.ResultAuthTokenExpired)
	}
	if got := loginResultCode(errNoAccount); got != rmc.ResultAuthValidationFail {
		t.Errorf("unknown account -> %#x, want ValidationFailed %#x", got, rmc.ResultAuthValidationFail)
	}
}

// TestProvenLoginUsesTheAccountPID is the point of all of it: end to end, the
// PID in the ticket is the one nx-baas proved, not one hashed from a name
// anybody could have sent.
func TestProvenLoginUsesTheAccountPID(t *testing.T) {
	const accountPID = 0x1122334455
	baas := newFakeBaas(t, accountPID)
	ids := newIdentity(baas.URL, "secret-key")

	authAddr, secureAddr, _ := startWith(t, "mario-kart-8-deluxe", ids)
	key := titleAccessKey(t, "mario-kart-8-deluxe")
	token := jwt(t, map[string]any{"sub": "user-1", "openpak": "nx2.bound"})

	c := dial(t, authAddr, key)
	c.handshake(nil)
	w := rmc.NewWriter()
	w.String("ignored-name") // the name is a claim; the token is the proof
	w.Raw(authInfoHolder(token))
	resp := c.call(0x0A, 0x02, w.Bytes())
	if resp.IsError {
		t.Fatalf("login refused: %#08x", resp.ErrorCode|rmc.ErrorCodeBit)
	}
	c.readLoginExResult(resp.Body)
	c.openTicket()

	if c.pid != accountPID {
		t.Fatalf("PID = %#x, want the account's %#x — the login name must not decide identity", c.pid, accountPID)
	}
	if baas.gotToken != token {
		t.Errorf("nx-baas got token %q", baas.gotToken)
	}
	if baas.gotOpenPak != "nx2.bound" {
		t.Errorf("nx-baas got openpak %q, want the claim forwarded", baas.gotOpenPak)
	}
	if baas.gotKey != "secret-key" {
		t.Errorf("internal key = %q", baas.gotKey)
	}
	// The voice lookup (voice.go) finds this player by account.
	if m, ok := ids.members.Load(uint64(accountPID)); !ok || m.(member).AccountID != "acct-1" {
		t.Errorf("proven login not remembered for voice: %v", m)
	}

	// And the proven PID is what the secure stage recovers from the ticket —
	// which is what makes the session authenticated rather than asserted.
	s := dial(t, secureAddr, key)
	s.pid, s.ticket, s.sessionKey = c.pid, c.ticket, c.sessionKey
	s.handshake(s.secureConnectPayload(1))
	idResp := s.call(ProtoUtility, 0x01, nil)
	got, _ := rmc.NewReader(idResp.Body).U64()
	if got != accountPID {
		t.Fatalf("secure stage sees PID %#x, want %#x", got, accountPID)
	}
}

// TestUnprovenLoginFallsBackUntilEnforced. The fallback is what lets the fleet
// migrate without locking everyone out; enforcement is what ends it.
func TestUnprovenLoginFallsBackUntilEnforced(t *testing.T) {
	baas := newFakeBaas(t, 999)
	baas.status = http.StatusUnauthorized // the token will not prove
	ids := newIdentity(baas.URL, "k")

	authAddr, _, _ := startWith(t, "mario-kart-8-deluxe", ids)
	key := titleAccessKey(t, "mario-kart-8-deluxe")
	token := jwt(t, map[string]any{"sub": "nobody"})

	login := func() *rmc.RMCMessage {
		c := dial(t, authAddr, key)
		c.handshake(nil)
		w := rmc.NewWriter()
		w.String("claimed-name")
		w.Raw(authInfoHolder(token))
		return c.call(0x0A, 0x02, w.Bytes())
	}

	// Fallback on: the login still succeeds, on the unproven name.
	*requireIdentity = false
	if resp := login(); resp.IsError {
		t.Fatalf("fallback login refused: %#08x", resp.ErrorCode|rmc.ErrorCodeBit)
	}

	// Enforcing: the same login is refused, with the retryable code, because
	// an unproven token is exactly the case a fresh token can fix.
	*requireIdentity = true
	t.Cleanup(func() { *requireIdentity = true }) // restore the production default
	resp := login()
	if !resp.IsError {
		t.Fatal("enforcing, but an unprovable token still logged in")
	}
	if got := resp.ErrorCode; got != rmc.ResultAuthTokenExpired {
		t.Fatalf("refusal = %#x, want TokenExpired %#x", got, rmc.ResultAuthTokenExpired)
	}
}

// TestEnforcingClosesTheTicketlessRecallPath. The by-IP recall lets a secure
// CONNECT with no ticket inherit whoever last logged in from that address.
// While everyone is an unproven name that costs nothing; with real accounts it
// hands a stranger behind the same public address somebody else's session.
func TestEnforcingClosesTheTicketlessRecallPath(t *testing.T) {
	*allowTicketless = true
	t.Cleanup(func() { *allowTicketless = false })
	baas := newFakeBaas(t, 0x5150)
	ids := newIdentity(baas.URL, "k")
	authAddr, secureAddr, _ := startWith(t, "mario-kart-8-deluxe", ids)
	key := titleAccessKey(t, "mario-kart-8-deluxe")

	// A genuine login, so the recall table holds a real account's PID.
	c := dial(t, authAddr, key)
	c.handshake(nil)
	w := rmc.NewWriter()
	w.String("victim")
	w.Raw(authInfoHolder(jwt(t, map[string]any{"sub": "victim"})))
	if resp := c.call(0x0A, 0x02, w.Bytes()); resp.IsError {
		t.Fatalf("login: %#08x", resp.ErrorCode|rmc.ErrorCodeBit)
	}

	// Not enforcing: an empty CONNECT from the same address inherits it.
	*requireIdentity = false
	s := dial(t, secureAddr, key)
	s.send(&prudplite.Packet{Type: prudplite.Syn})
	s.connSig = s.recv().ConnectionSig
	if ack := s.handshake(nil); ack != nil && len(ack) != 0 {
		t.Logf("lenient path answered %d bytes", len(ack))
	}

	// Enforcing: the same ticketless CONNECT gets no reply at all, because
	// there is nothing in it that proves who is calling.
	*requireIdentity = true
	t.Cleanup(func() { *requireIdentity = true }) // restore the production default

	s2 := dial(t, secureAddr, key)
	s2.send(&prudplite.Packet{Type: prudplite.Syn})
	synAck := s2.recv()
	s2.connSig = synAck.ConnectionSig
	connect := &prudplite.Packet{
		Type:       prudplite.Connect,
		Flags:      prudplite.FlagReliable | prudplite.FlagNeedsAck,
		SequenceID: 1,
	}
	connect.SourceStreamType, connect.SourceVirtualPort = prudplite.StreamState, 0x0F
	connect.DestinationStreamType, connect.DestinationVirtualPort = prudplite.StreamState, 0x01
	connect.Signature = prudplite.LitePacketSignature(key, connect, s2.connSig)
	s2.send(connect)

	s2.conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 64)
	if n, err := s2.conn.Read(buf); err == nil && n > 0 {
		// A DISCONNECT is the refusal — immediate, where the old behaviour
		// was thirty seconds of retransmitting into silence. The one answer
		// that would mean the client got in is a Connect-Ack.
		if p, _, err := prudplite.Decode(buf[:n]); err == nil &&
			p.Type == prudplite.Connect && p.HasFlag(prudplite.FlagAck) {
			t.Fatalf("enforcing, but a ticketless CONNECT was admitted: %x", buf[:n])
		}
	}
}

// TestOutdatedVersionIsRefusedAtLogin: a token naming an older version than
// nx-baas's latest gets ApplicationVersionIsOld (2306-0819, the console's
// update dialog); the latest logs in; an nx-baas that cannot answer lets it in.
func TestOutdatedVersionIsRefusedAtLogin(t *testing.T) {
	baas := newFakeBaas(t, 0x42)
	ids := newIdentity(baas.URL, "k")
	authAddr, _, _ := startWith(t, "mario-kart-8-deluxe", ids)
	key := titleAccessKey(t, "mario-kart-8-deluxe")

	login := func(av string) *rmc.RMCMessage {
		token := jwt(t, map[string]any{"sub": "user-1", "openpak": "nx2.bound",
			"nintendo": map[string]any{"ai": "0100152000022000", "av": av}})
		c := dial(t, authAddr, key)
		c.handshake(nil)
		w := rmc.NewWriter()
		w.String("name")
		w.Raw(authInfoHolder(token))
		return c.call(0x0A, 0x02, w.Bytes())
	}

	baas.latest = "00150000"
	if resp := login("00140000"); !resp.IsError || resp.ErrorCode != rmc.ResultAppVersionOld {
		t.Fatalf("old version: error=%v code=%#08x, want ApplicationVersionIsOld", resp.IsError, resp.ErrorCode)
	}
	if baas.gotVersion != "0100152000022000/00140000" {
		t.Errorf("nx-baas asked about %q", baas.gotVersion)
	}
	if resp := login("00150000"); resp.IsError {
		t.Fatalf("latest version refused: %#08x", resp.ErrorCode)
	}
	baas.latest = "" // the endpoint answers 404
	if resp := login("00140000"); resp.IsError {
		t.Fatalf("unanswerable check refused the login: %#08x", resp.ErrorCode)
	}
}

func TestAppClaims(t *testing.T) {
	ai, av := appClaims(jwt(t, map[string]any{"nintendo": map[string]any{"ai": "0100152000022000", "av": "00150000"}}))
	if ai != "0100152000022000" || av != "00150000" {
		t.Fatalf("got %q %q", ai, av)
	}
	if ai, av := appClaims("nx2.bare"); ai != "" || av != "" {
		t.Fatalf("bare claim: %q %q", ai, av)
	}
}

// TestEnforcementIsTheDefault pins the public posture at the flag
// definition: enforcement on unless a run explicitly opts out. The DefValue
// read is immune to whatever earlier tests left in the live variable.
func TestEnforcementIsTheDefault(t *testing.T) {
	if got := flag.Lookup("require-identity").DefValue; got != "true" {
		t.Errorf("require-identity default = %q, want true (public mode enforces)", got)
	}
}

// TestStartupRefusesEnforcementWithoutResolver is the fail-closed gate:
// enforcement with no resolver is a misconfiguration, and starting anyway
// would serve a public listener that proves nothing.
func TestStartupRefusesEnforcementWithoutResolver(t *testing.T) {
	if err := checkIdentityConfig(newIdentity("", ""), true); err == nil {
		t.Error("enforcement without a resolver passed the startup check")
	}
	if err := checkIdentityConfig(newIdentity("", ""), false); err != nil {
		t.Errorf("isolated dev mode failed the startup check: %v", err)
	}
	if err := checkIdentityConfig(newIdentity("http://127.0.0.1:9", "k"), true); err != nil {
		t.Errorf("configured enforcement failed the startup check: %v", err)
	}
}

// TestEnforcedLoginWithoutResolverIsRefused is the second layer: even if the
// startup gate were bypassed, resolveLogin refuses instead of minting a
// ticket for an unproven name. Non-retryable — retrying cannot fix the
// server's configuration.
func TestEnforcedLoginWithoutResolverIsRefused(t *testing.T) {
	authAddr, _, _ := startWith(t, "mario-kart-8-deluxe", newIdentity("", ""))
	key := titleAccessKey(t, "mario-kart-8-deluxe")

	*requireIdentity = true
	t.Cleanup(func() { *requireIdentity = true })

	c := dial(t, authAddr, key)
	c.handshake(nil)
	w := rmc.NewWriter()
	w.String("anybody")
	resp := c.call(0x0A, 0x02, w.Bytes())
	if !resp.IsError {
		t.Fatal("enforced with no resolver, but a bare name logged in")
	}
	if resp.ErrorCode != rmc.ResultAuthValidationFail {
		t.Fatalf("refusal = %#x, want ValidationFailed %#x", resp.ErrorCode, rmc.ResultAuthValidationFail)
	}
}

// TestNoTokenLoginIsRefusedWhenEnforced. A login carrying no AuthenticationInfo
// has nothing to prove: enforced it is refused (unparseable, not retryable);
// in isolated dev mode it still falls back, which is the documented shape of
// that mode and nothing else.
func TestNoTokenLoginIsRefusedWhenEnforced(t *testing.T) {
	authAddr, _, _ := startWith(t, "mario-kart-8-deluxe", newIdentity("http://127.0.0.1:9", "k"))
	key := titleAccessKey(t, "mario-kart-8-deluxe")

	login := func() *rmc.RMCMessage {
		c := dial(t, authAddr, key)
		c.handshake(nil)
		w := rmc.NewWriter()
		w.String("tokenless")
		return c.call(0x0A, 0x02, w.Bytes())
	}

	*requireIdentity = true
	t.Cleanup(func() { *requireIdentity = true })
	if resp := login(); !resp.IsError || resp.ErrorCode != rmc.ResultAuthTokenParse {
		t.Fatalf("tokenless enforced login: error=%v code=%#x, want TokenParse refusal", resp.IsError, resp.ErrorCode)
	}

	*requireIdentity = false
	if resp := login(); resp.IsError {
		t.Fatalf("isolated dev fallback refused a tokenless login: %#08x", resp.ErrorCode|rmc.ErrorCodeBit)
	}
}

// TestForeignTokenIsRefusedWhenEnforced. A well-formed token nx-baas does not
// know (404: genuine JWT, foreign account) is not retryable — no fresh token
// from the same account will prove — so it gets ValidationFailed, while the
// isolated dev mode still falls back.
func TestForeignTokenIsRefusedWhenEnforced(t *testing.T) {
	baas := newFakeBaas(t, 999)
	baas.status = http.StatusNotFound // well-formed, unknown account
	ids := newIdentity(baas.URL, "k")

	authAddr, _, _ := startWith(t, "mario-kart-8-deluxe", ids)
	key := titleAccessKey(t, "mario-kart-8-deluxe")

	login := func() *rmc.RMCMessage {
		c := dial(t, authAddr, key)
		c.handshake(nil)
		w := rmc.NewWriter()
		w.String("stranger")
		w.Raw(authInfoHolder(jwt(t, map[string]any{"sub": "stranger"})))
		return c.call(0x0A, 0x02, w.Bytes())
	}

	*requireIdentity = true
	t.Cleanup(func() { *requireIdentity = true })
	if resp := login(); !resp.IsError || resp.ErrorCode != rmc.ResultAuthValidationFail {
		t.Fatalf("foreign token enforced login: error=%v code=%#x, want ValidationFailed", resp.IsError, resp.ErrorCode)
	}

	*requireIdentity = false
	if resp := login(); resp.IsError {
		t.Fatalf("isolated dev fallback refused a foreign token: %#08x", resp.ErrorCode|rmc.ErrorCodeBit)
	}
}

// TestRequireIdentityEnvOverride. The environment sets the flag when the
// command line did not; an explicit flag beats the environment; the default
// is enforcement.
func TestRequireIdentityEnvOverride(t *testing.T) {
	prev := *requireIdentity
	t.Cleanup(func() { *requireIdentity = prev })

	t.Setenv("NX_REQUIRE_IDENTITY", "false")
	applyRequireIdentityEnv()
	if *requireIdentity {
		t.Error("NX_REQUIRE_IDENTITY=false left enforcement on")
	}

	t.Setenv("NX_REQUIRE_IDENTITY", "1")
	applyRequireIdentityEnv()
	if !*requireIdentity {
		t.Error("NX_REQUIRE_IDENTITY=1 left enforcement off")
	}

	// An explicit flag wins over the environment: swap in a FlagSet where
	// require-identity was Set, and the environment must not touch the live
	// variable.
	t.Setenv("NX_REQUIRE_IDENTITY", "false")
	*requireIdentity = true
	old := flag.CommandLine
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.Bool("require-identity", true, "")
	if err := fs.Set("require-identity", "true"); err != nil {
		t.Fatal(err)
	}
	flag.CommandLine = fs
	t.Cleanup(func() { flag.CommandLine = old })
	applyRequireIdentityEnv()
	if !*requireIdentity {
		t.Error("explicit flag lost to the environment")
	}
}
