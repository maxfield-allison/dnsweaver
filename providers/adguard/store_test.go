package adguard

import "testing"

func TestEachListFileIsAStore(t *testing.T) {
	store := func(url, file string) string {
		t.Helper()
		p, err := New("dns", &Config{URL: url, Username: "user", Password: "pass", Zone: "example.com", TTL: 300, FilterDir: "/lists", FilterFile: file, InstanceID: "test"})
		if err != nil {
			t.Fatal(err)
		}
		id, zone := p.FilteredStore()
		if zone != "example.com" {
			t.Errorf("lists zone %q", zone)
		}
		return id
	}
	first := store("http://adguard:3000", "one.txt")
	if first != store("http://adguard:3000", "one.txt") {
		t.Error("one file is two stores")
	}
	if first == store("http://adguard:3000", "two.txt") {
		t.Error("two files are one store")
	}
	if first == store("http://other:3000", "one.txt") {
		t.Error("two servers are one store")
	}
}
