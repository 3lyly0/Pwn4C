package updater

import "testing"

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v1.2.3", "v1.2.3", 0},
		{"1.2.3", "v1.2.3", 0},
		{"v1.2.4", "v1.2.3", 1},
		{"v1.3.0", "v1.2.9", 1},
		{"v2.0.0", "v1.9.9", 1},
		{"v1.2.3", "v1.2.4", -1},
		{"v1.2.9", "v1.3.0", -1},
		{"v1.9.9", "v2.0.0", -1},
		{"dev", "v1.0.0", -1},
		{"v1.0.0", "dev", 1},
		{"dev", "dev", 0},
		{"v1.2", "v1.2.3", -1},
		{"v1.2.3", "v1.2", 1},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestParseSemver(t *testing.T) {
	cases := []struct {
		in   string
		want semver
	}{
		{"v1.2.3", semver{1, 2, 3}},
		{"1.2.3", semver{1, 2, 3}},
		{"v10.0.7", semver{10, 0, 7}},
		{"v1.6.1-beta1", semver{1, 6, 1}},
		{"v1.6.1+build7", semver{1, 6, 1}},
		{"v1.6.1-68-gabc123", semver{1, 6, 1}},
		{"v1.6.1-", semver{1, 6, 1}},
		{"v1.2", semver{}},
		{"v1.2.x", semver{}},
		{"", semver{}},
	}
	for _, c := range cases {
		if got := parseSemver(c.in); got != c.want {
			t.Errorf("parseSemver(%q) = %+v, want %+v", c.in, got, c.want)
		}
	}
}
