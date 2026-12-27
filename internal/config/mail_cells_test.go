package config

import (
	"strings"
	"testing"
)

func TestMailCells(t *testing.T) {
	good := "heuc1 mx.heuc1.krotrimail.com 8.8.8.8 2606:4700::1111; heuc2 mx.heuc2.krotrimail.com 8.8.4.4"
	cells, err := ParseMailCells(good)
	if err != nil || len(cells) != 2 || cells["heuc1"].MX != "mx.heuc1.krotrimail.com" || len(cells["heuc1"].IPs) != 2 || cells["heuc2"].IPs[0].String() != "8.8.4.4" {
		t.Fatalf("%+v %v", cells, err)
	}
	for _, raw := range []string{
		"heuc1", "heuc1 mx.example.com", "heuc1 mx.example.com 2606:4700::1111", "HEUC1 mx.example.com 8.8.8.8",
		"heuc1 mx.example.com. 8.8.8.8", "heuc1 example 8.8.8.8", "heuc1 mx.example.com nonsense", "heuc1 mx.example.com 8.8.8.8/32",
		"heuc1 mx.example.com 8.8.8.8 8.8.8.8", "heuc1 mx.example.com 8.8.8.8;", good + "; heuc1 mx.other.com 8.8.8.8",
		"heuc1 mx.example.com 8.8.8.8" + strings.Repeat(" 8.8.4.4", 10),
	} {
		if _, err := ParseMailCells(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	for _, ip := range []string{"10.0.0.1", "127.0.0.1", "0.0.0.0", "0.1.2.3", "169.254.1.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "192.0.0.8", "192.0.2.1",
		"192.88.99.1", "198.18.0.1", "198.51.100.1", "203.0.113.10", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "fc00::1",
		"fec0::1", "ff02::1", "2001:db8::1", "2001::1", "2002::1", "3fff::1", "64:ff9b::1", "::ffff:8.8.8.8", "2606:4700::1111%eth0"} {
		_, err := ParseMailCells("heuc1 mx.example.com 8.8.8.8 " + ip)
		if err == nil {
			t.Errorf("accepted address %s", ip)
		} else if strings.Contains(err.Error(), ip) && len(ip) > 3 {
			t.Errorf("the error repeats the address: %v", err)
		}
	}
}

func TestLoadMailCells(t *testing.T) {
	good := "heuc1 mx.heuc1.krotrimail.com 8.8.8.8"
	for _, c := range []struct {
		tenancy, raw, want string
		ok                 bool
	}{
		{"multi", "", "", true}, {"single", " ", "", true}, {"multi", "  " + good + "\n", good, true},
		{"single", good, "", false}, {"multi", "heuc1", "", false},
	} {
		t.Setenv(MailCellsEnv, c.raw)
		if got, err := loadMailCells(c.tenancy); got != c.want || (err == nil) != c.ok {
			t.Errorf("%s %q: %q, %v", c.tenancy, c.raw, got, err)
		}
	}
}
