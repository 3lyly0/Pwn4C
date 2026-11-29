package updater

const ManifestPubKeyHex = "0000000000000000000000000000000000000000000000000000000000000000"

var manifestVerifyKey = ManifestPubKeyHex

func updatesEnabled() bool {
	return manifestVerifyKey != ManifestPubKeyHex
}
