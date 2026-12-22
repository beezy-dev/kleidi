package tpm2provider

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func cloneBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// ensureSRK ensures an ECC P-256 Storage Root Key exists at persistentHandle.
// If absent, it creates the primary key under TPM_RH_OWNER and attempts EvictControl;
// if EvictControl fails (e.g., restricted owner hierarchy), it returns the transient
// handle with transient=true so the caller can flush it on Close.
func ensureSRK(rwc transport.TPM, persistentHandle tpm2.TPMHandle) (tpm2.TPMHandle, tpm2.TPM2BName, *tpm2.TPMTPublic, bool, error) {
	readRsp, err := tpm2.ReadPublic{
		ObjectHandle: persistentHandle,
	}.Execute(rwc)
	if err == nil {
		pub, pubErr := readRsp.OutPublic.Contents()
		if pubErr != nil {
			return 0, tpm2.TPM2BName{}, nil, false, fmt.Errorf("decode SRK OutPublic: %w", pubErr)
		}
		return persistentHandle, readRsp.Name, pub, false, nil
	}
	// Only a missing handle justifies creating a new SRK; any other failure
	// (busy, locality, lockout...) must surface rather than create a mismatched key.
	if !errors.Is(err, tpm2.TPMRCHandle) {
		return 0, tpm2.TPM2BName{}, nil, false, fmt.Errorf("TPM2_ReadPublic SRK 0x%08x failed: %w", uint32(persistentHandle), err)
	}

	primaryRsp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(rwc)
	if err != nil {
		return 0, tpm2.TPM2BName{}, nil, false, fmt.Errorf("TPM2_CreatePrimary SRK failed: %w", err)
	}

	pub, pubErr := primaryRsp.OutPublic.Contents()
	if pubErr != nil {
		_, _ = tpm2.FlushContext{FlushHandle: primaryRsp.ObjectHandle}.Execute(rwc)
		return 0, tpm2.TPM2BName{}, nil, false, fmt.Errorf("decode primary SRK OutPublic: %w", pubErr)
	}

	if _, evictErr := (tpm2.EvictControl{
		Auth:             tpm2.TPMRHOwner,
		ObjectHandle:     tpm2.NamedHandle{Handle: primaryRsp.ObjectHandle, Name: primaryRsp.Name},
		PersistentHandle: tpm2.TPMIDHPersistent(persistentHandle),
	}).Execute(rwc); evictErr == nil {
		_, _ = tpm2.FlushContext{FlushHandle: primaryRsp.ObjectHandle}.Execute(rwc)
		return persistentHandle, primaryRsp.Name, pub, false, nil
	}

	return primaryRsp.ObjectHandle, primaryRsp.Name, pub, true, nil
}

// getHybridRandom mixes hardware/TPM randomness from TPM2_GetRandom with Go crypto/rand.
func getHybridRandom(rwc transport.TPM, n int) ([]byte, error) {
	if n <= 0 || n > 64 {
		return nil, fmt.Errorf("invalid random length %d (expected 1..64)", n)
	}
	osRand := make([]byte, n)
	defer zeroBytes(osRand)
	if _, err := rand.Read(osRand); err != nil {
		return nil, fmt.Errorf("crypto/rand.Read failed: %w", err)
	}

	tpmRsp, err := tpm2.GetRandom{
		BytesRequested: uint16(n),
	}.Execute(rwc)
	if err != nil {
		return nil, fmt.Errorf("TPM2_GetRandom failed: %w", err)
	}
	if len(tpmRsp.RandomBytes.Buffer) != n {
		return nil, fmt.Errorf("TPM2_GetRandom returned %d bytes, expected %d", len(tpmRsp.RandomBytes.Buffer), n)
	}
	defer zeroBytes(tpmRsp.RandomBytes.Buffer)

	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = osRand[i] ^ tpmRsp.RandomBytes.Buffer[i]
	}
	return out, nil
}

func buildPCRSelection(pcrs []uint) (tpm2.TPMLPCRSelection, error) {
	var mask [3]byte
	for _, pcr := range pcrs {
		if pcr > 23 {
			return tpm2.TPMLPCRSelection{}, fmt.Errorf("invalid PCR index %d", pcr)
		}
		mask[pcr/8] |= byte(1 << (pcr % 8))
	}
	return tpm2.TPMLPCRSelection{
		PCRSelections: []tpm2.TPMSPCRSelection{
			{
				Hash:      tpm2.TPMAlgSHA256,
				PCRSelect: mask[:],
			},
		},
	}, nil
}

func computePCRPolicyDigest(rwc transport.TPM, policyCfg PCRPolicyConfig, hasAuthValue bool) ([]byte, error) {
	sel, err := buildPCRSelection(policyCfg.PCRs)
	if err != nil {
		return nil, err
	}

	sess, cleanup, err := tpm2.PolicySession(rwc, tpm2.TPMAlgSHA256, 16, tpm2.Trial())
	if err != nil {
		return nil, fmt.Errorf("start TPM trial policy session: %w", err)
	}
	defer func() { _ = cleanup() }()

	if _, err := (tpm2.PolicyPCR{
		PolicySession: sess.Handle(),
		Pcrs:          sel,
	}).Execute(rwc); err != nil {
		return nil, fmt.Errorf("TPM2_PolicyPCR (trial) failed: %w", err)
	}

	if hasAuthValue {
		if _, err := (tpm2.PolicyAuthValue{
			PolicySession: sess.Handle(),
		}).Execute(rwc); err != nil {
			return nil, fmt.Errorf("TPM2_PolicyAuthValue (trial) failed: %w", err)
		}
	}

	pgd, err := tpm2.PolicyGetDigest{
		PolicySession: sess.Handle(),
	}.Execute(rwc)
	if err != nil {
		return nil, fmt.Errorf("TPM2_PolicyGetDigest failed: %w", err)
	}
	return cloneBytes(pgd.PolicyDigest.Buffer), nil
}

func sealedObjectAttributes(fixed, pcrEnabled bool) tpm2.TPMAObject {
	attrs := tpm2.TPMAObject{
		FixedTPM:     fixed,
		FixedParent:  fixed,
		UserWithAuth: !pcrEnabled,
		NoDA:         true,
	}
	if pcrEnabled {
		attrs.AdminWithPolicy = true
	}
	return attrs
}

func sealKEK(rwc transport.TPM, srkHandle tpm2.TPMHandle, srkName tpm2.TPM2BName, kek, authValue []byte, pcrPolicy *PCRPolicyConfig) (string, string, error) {
	var authPolicy tpm2.TPM2BDigest
	pcrEnabled := pcrPolicy != nil && pcrPolicy.Enabled
	if pcrEnabled {
		digest, err := computePCRPolicyDigest(rwc, *pcrPolicy, len(authValue) > 0)
		if err != nil {
			return "", "", err
		}
		authPolicy = tpm2.TPM2BDigest{Buffer: digest}
	}

	pubTemplate := tpm2.TPMTPublic{
		Type:             tpm2.TPMAlgKeyedHash,
		NameAlg:          tpm2.TPMAlgSHA256,
		ObjectAttributes: sealedObjectAttributes(true, pcrEnabled),
		AuthPolicy:       authPolicy,
		Parameters:       tpm2.NewTPMUPublicParms(tpm2.TPMAlgKeyedHash, &tpm2.TPMSKeyedHashParms{}),
	}

	createRsp, err := tpm2.Create{
		ParentHandle: tpm2.NamedHandle{
			Handle: srkHandle,
			Name:   srkName,
		},
		InSensitive: tpm2.TPM2BSensitiveCreate{
			Sensitive: &tpm2.TPMSSensitiveCreate{
				UserAuth: tpm2.TPM2BAuth{Buffer: cloneBytes(authValue)},
				Data:     tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: cloneBytes(kek)}),
			},
		},
		InPublic: tpm2.New2B(pubTemplate),
	}.Execute(rwc)
	if err != nil {
		return "", "", fmt.Errorf("TPM2_Create sealed KEK failed: %w", err)
	}

	pubBytes := tpm2.Marshal(createRsp.OutPublic)
	privBytes := tpm2.Marshal(createRsp.OutPrivate)
	return base64.StdEncoding.EncodeToString(pubBytes), base64.StdEncoding.EncodeToString(privBytes), nil
}

func makeDuplicableSealedBlob(rwc transport.TPM, kek, authValue []byte, pcrPolicy *PCRPolicyConfig) (*tpm2.TPMTPublic, []byte, error) {
	obfuscation := make([]byte, 32)
	defer zeroBytes(obfuscation)
	if _, err := rand.Read(obfuscation); err != nil {
		return nil, nil, fmt.Errorf("generate obfuscation seed: %w", err)
	}

	var authPolicy tpm2.TPM2BDigest
	pcrEnabled := pcrPolicy != nil && pcrPolicy.Enabled
	if pcrEnabled {
		if rwc == nil {
			return nil, nil, errors.New("TPM connection required to compute PCR policy digest")
		}
		digest, err := computePCRPolicyDigest(rwc, *pcrPolicy, len(authValue) > 0)
		if err != nil {
			return nil, nil, err
		}
		authPolicy = tpm2.TPM2BDigest{Buffer: digest}
	}

	// TCG Part 1 "Public Area Creation": KeyedHash Unique = H_nameAlg(seedValue || sensitiveData)
	h := sha256.New()
	_, _ = h.Write(obfuscation)
	_, _ = h.Write(kek)
	uniqueDigest := h.Sum(nil)

	pub := tpm2.TPMTPublic{
		Type:             tpm2.TPMAlgKeyedHash,
		NameAlg:          tpm2.TPMAlgSHA256,
		ObjectAttributes: sealedObjectAttributes(false, pcrEnabled),
		AuthPolicy:       authPolicy,
		Parameters:       tpm2.NewTPMUPublicParms(tpm2.TPMAlgKeyedHash, &tpm2.TPMSKeyedHashParms{}),
		Unique:           tpm2.NewTPMUPublicID(tpm2.TPMAlgKeyedHash, &tpm2.TPM2BDigest{Buffer: uniqueDigest}),
	}

	sensitive := tpm2.TPMTSensitive{
		SensitiveType: tpm2.TPMAlgKeyedHash,
		AuthValue:     tpm2.TPM2BAuth{Buffer: cloneBytes(authValue)},
		SeedValue:     tpm2.TPM2BDigest{Buffer: cloneBytes(obfuscation)},
		Sensitive:     tpm2.NewTPMUSensitiveComposite(tpm2.TPMAlgKeyedHash, &tpm2.TPM2BSensitiveData{Buffer: cloneBytes(kek)}),
	}
	marshaled := tpm2.Marshal(sensitive)
	zeroBytes(sensitive.AuthValue.Buffer)
	zeroBytes(sensitive.SeedValue.Buffer)
	return &pub, marshaled, nil
}

func unsealKEK(rwc transport.TPM, srkHandle tpm2.TPMHandle, srkName tpm2.TPM2BName, rec *SealedKeyRecord, authValue []byte) ([]byte, error) {
	if rec == nil {
		return nil, errors.New("key record cannot be nil")
	}
	pubRaw, err := base64.StdEncoding.DecodeString(rec.PublicB64)
	if err != nil {
		return nil, fmt.Errorf("decode key public blob: %w", err)
	}
	privRaw, err := base64.StdEncoding.DecodeString(rec.PrivateB64)
	if err != nil {
		return nil, fmt.Errorf("decode key private blob: %w", err)
	}

	pub2B, err := tpm2.Unmarshal[tpm2.TPM2BPublic](pubRaw)
	if err != nil {
		return nil, fmt.Errorf("unmarshal TPM2BPublic: %w", err)
	}
	priv2B, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](privRaw)
	if err != nil {
		return nil, fmt.Errorf("unmarshal TPM2BPrivate: %w", err)
	}

	loadRsp, err := tpm2.Load{
		ParentHandle: tpm2.NamedHandle{
			Handle: srkHandle,
			Name:   srkName,
		},
		InPrivate: *priv2B,
		InPublic:  *pub2B,
	}.Execute(rwc)
	if err != nil {
		return nil, fmt.Errorf("TPM2_Load failed for %q: %w", rec.KeyID, err)
	}
	defer func() {
		_, _ = tpm2.FlushContext{FlushHandle: loadRsp.ObjectHandle}.Execute(rwc)
	}()

	var itemHandle tpm2.AuthHandle
	if rec.PCRPolicy != nil && rec.PCRPolicy.Enabled {
		sel, selErr := buildPCRSelection(rec.PCRPolicy.PCRs)
		if selErr != nil {
			return nil, selErr
		}
		hasAuth := len(authValue) > 0
		var opts []tpm2.AuthOption
		if hasAuth {
			opts = append(opts, tpm2.Auth(cloneBytes(authValue)))
		}
		sess := tpm2.Policy(tpm2.TPMAlgSHA256, 16, func(t transport.TPM, handle tpm2.TPMISHPolicy, _ tpm2.TPM2BNonce) error {
			if _, pErr := (tpm2.PolicyPCR{
				PolicySession: handle,
				Pcrs:          sel,
			}).Execute(t); pErr != nil {
				return pErr
			}
			if hasAuth {
				if _, aErr := (tpm2.PolicyAuthValue{
					PolicySession: handle,
				}).Execute(t); aErr != nil {
					return aErr
				}
			}
			return nil
		}, opts...)
		itemHandle = tpm2.AuthHandle{
			Handle: loadRsp.ObjectHandle,
			Name:   loadRsp.Name,
			Auth:   sess,
		}
	} else {
		itemHandle = tpm2.AuthHandle{
			Handle: loadRsp.ObjectHandle,
			Name:   loadRsp.Name,
			Auth:   tpm2.PasswordAuth(cloneBytes(authValue)),
		}
	}

	unsealRsp, err := tpm2.Unseal{
		ItemHandle: itemHandle,
	}.Execute(rwc)
	if err != nil {
		return nil, fmt.Errorf("TPM2_Unseal failed for %q: %w", rec.KeyID, err)
	}
	return cloneBytes(unsealRsp.OutData.Buffer), nil
}

func probeCapability(rwc transport.TPM) error {
	_, err := tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(tpm2.TPMPTManufacturer),
		PropertyCount: 1,
	}.Execute(rwc)
	return err
}
