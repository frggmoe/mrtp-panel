package panel

import (
	"strings"
	"testing"
)

func TestParseVPNGatePublicList(t *testing.T) {
	data := []byte("*vpn_servers\n" +
		"#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n" +
		"vpn-jp.example,203.0.113.10,900,20,1000,Japan,JP,1,2,3,4,2weeks,Operator,,YmFzZTY0\n" +
		"vpn-de.example,203.0.113.20,700,30,900,Germany,DE,1,2,3,4,2weeks,Operator,,YmFzZTY0\n" +
		"*")
	servers, err := parseVPNGatePublicList(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 || servers[0].HostName != "vpn-jp.example" || servers[0].Country != "JP" {
		t.Fatalf("unexpected servers: %+v", servers)
	}
	server, err := selectVPNGateServer(servers, "DE")
	if err != nil || server.HostName != "vpn-de.example" {
		t.Fatalf("unexpected country selection: %+v %v", server, err)
	}
	server, err = selectVPNGateServer(servers, "")
	if err != nil || server.HostName != "vpn-jp.example" {
		t.Fatalf("unexpected score selection: %+v %v", server, err)
	}
}

func TestSoftEtherPocCommands(t *testing.T) {
	commands := softEtherPocAccountCommands("vpn.example.com", 443, "wdtt_se_test", "vpn_se_test")
	if len(commands) != 4 {
		t.Fatalf("unexpected command count: %d", len(commands))
	}
	if !strings.Contains(commands[1], "/SERVER:vpn.example.com:443") ||
		!strings.Contains(commands[1], "/HUB:VPN") ||
		!strings.Contains(commands[1], "/USERNAME:vpn") ||
		!strings.Contains(commands[1], "/NICNAME:vpn_se_test") {
		t.Fatalf("unexpected account command: %s", commands[1])
	}
	if commands[2] != "AccountPasswordSet wdtt_se_test /PASSWORD:vpn" {
		t.Fatalf("unexpected password command: %s", commands[2])
	}
}
