package main

// Dos consolas simuladas contra un servidor desplegado (no contra uno local).
// Solo corre con NEXTWORK_SIM=<ip>; lo lanza servidor/pruebas/probar-salas.sh.
// No simula el juego ni Pia: comprueba lo que el servidor debe hacer.

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	switchnex "github.com/openpak/switch-nex"
	"github.com/openpak/switch-nex/prudplite"
	"github.com/openpak/switch-nex/rmc"
)

func simDial(t *testing.T, addr, name, key string) *client {
	t.Helper()
	pem, err := os.ReadFile(os.Getenv("NEXTWORK_CA"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	raw, err := tls.DialWithDialer(&net.Dialer{Timeout: 15 * time.Second}, "tcp", addr, &tls.Config{RootCAs: roots, ServerName: name})
	if err != nil {
		t.Fatalf("TLS con %s (%s): %v", addr, name, err)
	}
	t.Cleanup(func() { raw.Close() })
	ws, err := prudplite.UpgradeClient(raw, name)
	if err != nil {
		t.Fatalf("websocket: %v", err)
	}
	return &client{t: t, conn: ws, accessKey: key}
}

func simLogin(t *testing.T, ip, sni, key, tokenFile string) *client {
	t.Helper()
	token, err := os.ReadFile(tokenFile)
	if err != nil || len(token) == 0 {
		t.Fatalf("sin token en %s: %v", tokenFile, err)
	}
	c := simDial(t, ip+":443", sni, key)
	c.handshake(nil)
	content := rmc.NewWriter()
	content.String(string(token))
	content.U32(0)
	content.U32(0)
	content.U32(0)
	object := rmc.NewWriter()
	object.StructOf(0, func(*rmc.Writer) {})
	object.Struct(1, content.Bytes())
	w := rmc.NewWriter()
	w.String("simulada")
	w.String("AuthenticationInfo")
	w.U32(uint32(len(object.Bytes()) + 4))
	w.U32(uint32(len(object.Bytes())))
	w.Raw(object.Bytes())
	resp := c.call(0x0A, 0x02, w.Bytes())
	if resp.IsError {
		t.Fatalf("entrar: %#08x", resp.ErrorCode|rmc.ErrorCodeBit)
	}
	c.readLoginExResult(resp.Body)
	c.openTicket()

	station := switchnex.Parse(c.stationURL)
	t.Logf("pid=...%04d estación segura: %s", c.pid%10000, strings.SplitN(c.stationURL, ";PID", 2)[0])
	if !strings.HasPrefix(c.stationURL, "prudps:/") {
		// Una consola real manda entonces un CONNECT sin boleto, que el servidor rechaza.
		t.Errorf("AVISO CONSOLA: la estación no empieza por prudps:/ y una consola real no enviaría su boleto")
	}
	if station.Get("address") != ip {
		t.Fatalf("la estación apunta a %q, no a la VPS", station.Get("address"))
	}
	s := simDial(t, net.JoinHostPort(ip, station.Get("port")), ip, key)
	s.pid, s.ticket, s.sessionKey = c.pid, c.ticket, c.sessionKey
	if ack := s.handshake(s.secureConnectPayload(1)); len(ack) != 8 || le32(ack[4:]) != 0x11223344+1 {
		t.Fatalf("el servidor no demostró la clave de sesión: %x", ack)
	}
	return s
}

func simOK(t *testing.T, what string, m *rmc.RMCMessage) *rmc.RMCMessage {
	t.Helper()
	if m.IsError {
		t.Fatalf("%s: error %#08x", what, m.ErrorCode|rmc.ErrorCodeBit)
	}
	t.Logf("OK  %s", what)
	return m
}

// simEvent dice si c recibió el aviso 3001 (entra un jugador) de pid en gid.
func simEvent(c *client, gid uint32, pid uint64) bool {
	c.call(ProtoSecureConnection, 0x05, nil)
	for _, p := range c.pushes {
		if p.Protocol != ProtoNotification || len(p.Body) < 5+8+4+8+8 {
			continue
		}
		b := p.Body[5:]
		if binary.LittleEndian.Uint32(b[8:]) == 3001 && binary.LittleEndian.Uint64(b[12:]) == uint64(gid) && binary.LittleEndian.Uint64(b[20:]) == pid {
			return true
		}
	}
	return false
}

func simRegister(t *testing.T, c *client, lan, port string) string {
	t.Helper()
	first := "prudp:/address=" + lan + ";port=1;Pl=2;natf=0;natm=0;pmp=0;sid=15;type=2;upnp=0"
	w := rmc.NewWriter()
	w.List(1)
	w.String(first)
	r := rmc.NewReader(simOK(t, "registrar consola", c.call(ProtoSecureConnection, 0x04, w.Bytes())).Body)
	if q, err := r.U32(); err != nil || q != rmc.ResultSuccess {
		t.Fatalf("registro: %#x %v", q, err)
	}
	r.U32()
	public, err := r.String()
	if err != nil || switchnex.Parse(public).Get("address") == "" {
		t.Fatalf("sin dirección pública: %q %v", public, err)
	}
	if net.ParseIP(switchnex.Parse(public).Get("address")).IsPrivate() {
		t.Errorf("AVISO CONSOLA: el servidor ve una dirección pública que es privada (red de Docker): %s", switchnex.Parse(public).Get("address"))
	}
	w = rmc.NewWriter()
	w.String(first)
	w.String("prudp:/address=" + lan + ";port=" + port + ";Pl=2;natf=2;natm=1;pmp=0;sid=15;upnp=0")
	simOK(t, "actualizar dirección", c.call(ProtoSecureConnection, 0x07, w.Bytes()))
	w = rmc.NewWriter()
	w.U32(1)
	w.U32(1)
	w.U32(20)
	simOK(t, "informar del tipo de NAT", c.call(protoNAT, 0x05, w.Bytes()))
	return "prudp:/address=" + lan + ";port=" + port + ";Pl=2;natf=2;natm=1;sid=15;PID=" + itoa(c.pid)
}

func simSession(t *testing.T, what string, m *rmc.RMCMessage) uint32 {
	t.Helper()
	simOK(t, what, m)
	n, key, err := readJoinedSession(m.Body)
	if err != nil || len(key) == 0 {
		t.Fatalf("%s: sala ilegible o sin clave: %v", what, err)
	}
	t.Logf("    sala %d, jugadores=%d, clave de %d bytes", le32(m.Body[5:]), n, len(key))
	return le32(m.Body[5:])
}

func simMeet(t *testing.T, host, joiner *client, gid uint32, hostSt, joinSt string) {
	t.Helper()
	r := rmc.NewReader(simOK(t, "pedir direcciones del anfitrión", joiner.call(ProtoMatchMaking, 0x29, u32le(gid))).Body)
	n, _ := r.ListHeader()
	found := false
	for range n {
		s, err := r.String()
		if err != nil {
			t.Fatal(err)
		}
		found = found || switchnex.Parse(s).Get("PID") == itoa(host.pid)
	}
	if n < 2 || !found {
		t.Fatalf("direcciones del anfitrión incompletas (%d)", n)
	}
	if !simEvent(host, gid, joiner.pid) {
		t.Fatal("el anfitrión no recibió el aviso de que entró el otro jugador")
	}
	t.Log("OK  el anfitrión recibe el aviso del jugador nuevo")
	probe(t, joiner, hostSt, joinSt)
	probe(t, host, joinSt, hostSt)
	if len(probesReceived(t, host)) == 0 || len(probesReceived(t, joiner)) == 0 {
		t.Fatal("falta el aviso para abrir la conexión directa")
	}
	t.Log("OK  ambos reciben el aviso para abrir la conexión directa")
}

func simLeave(t *testing.T, c *client, gid uint32) {
	w := rmc.NewWriter()
	w.U32(gid)
	w.String("")
	simOK(t, "salir de la sala", c.call(0x32, 0x01, w.Bytes()))
}

func TestVPSSalas(t *testing.T) {
	ip := os.Getenv("NEXTWORK_SIM")
	if ip == "" {
		t.Skip("solo con NEXTWORK_SIM")
	}
	for _, g := range []struct {
		name, sni, key        string
		max                   uint16
		create, code, resolve uint32
	}{
		{"MarioKart8", "g2b309e01-lp1.s.n.srv.nintendo.net", os.Getenv("NEXTWORK_KEY_MK8"), 12, 0x26, 0x44, 0x45},
		{"Smash", "g23380901-lp1.s.n.srv.nintendo.net", os.Getenv("NEXTWORK_KEY_SMASH"), 4, 0x26, 0x37, 0x38},
	} {
		t.Run(g.name, func(t *testing.T) {
			a := simLogin(t, ip, g.sni, g.key, os.Getenv("NEXTWORK_TOK1"))
			b := simLogin(t, ip, g.sni, g.key, os.Getenv("NEXTWORK_TOK2"))
			if a.pid == b.pid {
				t.Fatal("las dos cuentas tienen el mismo jugador")
			}
			stA, stB := simRegister(t, a, "192.168.1.20", "50001"), simRegister(t, b, "10.20.30.40", "50002")

			t.Log("--- sala con código")
			h := rmc.NewReader(sessionHolderBytes(g.max, 3, 770077))
			h.String()
			h.U32()
			body, err := h.Buffer()
			if err != nil {
				t.Fatal(err)
			}
			w := rmc.NewWriter()
			w.StructOf(0, func(w *rmc.Writer) { w.Raw(body); w.List(0); w.U32(0) })
			gid := simSession(t, "crear sala", a.call(ProtoMatchmakeExt, g.create, w.Bytes()))
			if !simEvent(a, gid, a.pid) {
				t.Fatal("el creador no recibió su propio aviso")
			}
			_, c, err := rmc.NewReader(simOK(t, "pedir código", a.call(ProtoMatchmakeExt, g.code, nil)).Body).Struct()
			if err != nil {
				t.Fatal(err)
			}
			code, _ := c.String()
			w = rmc.NewWriter()
			w.String(code)
			got := le32(simOK(t, "buscar sala por código", b.call(ProtoMatchmakeExt, g.resolve, w.Bytes())).Body)
			if got != gid {
				t.Fatalf("el código lleva a la sala %d, no a %d", got, gid)
			}
			w = rmc.NewWriter()
			w.StructOf(0, func(w *rmc.Writer) { w.U32(gid) })
			if j := simSession(t, "unirse", b.call(ProtoMatchmakeExt, 0x27, w.Bytes())); j != gid {
				t.Fatal("se unió a otra sala")
			}
			simMeet(t, a, b, gid, stA, stB)
			simLeave(t, b, gid)
			simLeave(t, a, gid)
			w = rmc.NewWriter()
			w.String(code)
			if !b.call(ProtoMatchmakeExt, g.resolve, w.Bytes()).IsError {
				t.Error("la sala vacía sigue viva")
			} else {
				t.Log("OK  la sala vacía se cierra")
			}

			t.Log("--- partida automática")
			a.pushes, b.pushes = nil, nil
			w = rmc.NewWriter()
			w.StructOf(0, func(w *rmc.Writer) { w.Raw(body); w.List(0) })
			w.List(0)
			g1 := simSession(t, "buscar partida (1)", a.call(ProtoMatchmakeExt, 0x28, w.Bytes()))
			g2 := simSession(t, "buscar partida (2)", b.call(ProtoMatchmakeExt, 0x28, w.Bytes()))
			if g1 != g2 {
				t.Fatalf("cada uno acabó en una sala distinta: %d y %d", g1, g2)
			}
			simMeet(t, a, b, g1, stA, stB)
			simLeave(t, b, g1)
			simLeave(t, a, g1)
		})
	}
}
