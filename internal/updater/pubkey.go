package updater

const ManifestPubKeyHex = "d48c3eb8c190cdb59a8161746c27a1f6d30691d810bf14d4a8ada458c1b31f22"

var manifestVerifyKey = ManifestPubKeyHex

func updatesEnabled() bool {
	return manifestVerifyKey != ManifestPubKeyHex
}
