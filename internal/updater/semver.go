package updater

import (
	"strconv"
	"strings"
)

type semver struct {
	major int
	minor int
	patch int
}

func parseSemver(s string) semver {
	s = strings.TrimPrefix(s, "v")
	parts := strings.SplitN(s, ".", 3)
	if len(parts) != 3 {
		return semver{}
	}
	patchText := parts[2]
	if i := strings.IndexAny(patchText, "-+"); i >= 0 {
		patchText = patchText[:i]
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	patch, err3 := strconv.Atoi(patchText)
	if err1 != nil || err2 != nil || err3 != nil {
		return semver{}
	}
	return semver{major: major, minor: minor, patch: patch}
}

func Compare(a, b string) int {
	av, bv := parseSemver(a), parseSemver(b)
	if av.major != bv.major {
		return cmp(av.major, bv.major)
	}
	if av.minor != bv.minor {
		return cmp(av.minor, bv.minor)
	}
	return cmp(av.patch, bv.patch)
}

func cmp(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
