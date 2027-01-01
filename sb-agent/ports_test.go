package main

import (
	"os"
	"path/filepath"
	"testing"
)

// --cdn off 明确关闭优选，与未设置（默认优选）区分
func TestParseCDNOff(t *testing.T) {
	a := testApp(t)
	a.cdn = "off"
	a.parseCDN()
	if a.cdn != "off" || a.cdnHost != "" {
		t.Errorf("cdn off: cdn=%q host=%q", a.cdn, a.cdnHost)
	}
	a.cdn = "2"
	a.parseCDN()
	if a.cdnHost != cdnDomains[1] || a.cdn != cdnDomains[1] {
		t.Errorf("cdn index: cdn=%q host=%q", a.cdn, a.cdnHost)
	}
}

// 中危: PORT_MAP 按名 remap（derive 意图->实装）；保留端口全拒
func TestAudit2PortMapRemapAndReservedPorts(t *testing.T) {
	a := testApp(t)
	os.MkdirAll(filepath.Join(a.configDir, "conf"), 0o755)
	os.WriteFile(a.configFile(), []byte(`{"inbounds":[
		{"type":"vless","tag":"xtls-reality","listen_port":443,"users":[{"uuid":"x"}]},
		{"type":"snell","tag":"snell","listen_port":2083,"psk":"x"}]}`), 0o600)
	a.protocolIntent = defaultProtocols()
	a.portMapAligned = defaultProtocols()
	a.portMap = "59876,59876,59877,59877,59878,59879,"
	a.loadedPortMap = a.portMap
	a.deriveStateFromConfig()
	if a.protocols != "xtls-reality,snell" || a.portMap != "59876,59879" {
		t.Fatalf("portMap remap: %s %s", a.protocols, a.portMap)
	}
	for _, rp := range []string{"18080", "18081", "18083", "19090"} {
		for _, proto := range protoNames {
			if portsListValid(rp, proto) {
				t.Errorf("reserved port %s accepted for %s", rp, proto)
			}
		}
	}
}
