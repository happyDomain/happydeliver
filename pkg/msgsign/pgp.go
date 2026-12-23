// This file is part of the happyDeliver (R) project.
// Copyright (c) 2025-2026 happyDomain
// Authors: Pierre-Olivier Mercier, et al.
//
// This program is offered under a commercial and under the AGPL license.
// For commercial licensing, contact us at <contact@happydomain.org>.
//
// For AGPL licensing:
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package msgsign

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	pgperrors "github.com/ProtonMail/go-crypto/openpgp/errors"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"

	"git.happydns.org/happyDeliver/pkg/mailmsg"
)

const (
	// maxKeySize bounds one key, certifications included.
	maxKeySize = 1 << 20
	// maxKeys bounds how many keys one message is checked against.
	maxKeys = 16
	// minRSABits is the size below which an RSA key is weak.
	minRSABits = 2048
)

const armorPublicKey = "-----BEGIN PGP PUBLIC KEY BLOCK-----"

// foundKey is an OpenPGP key and where it comes from.
type foundKey struct {
	entity *openpgp.Entity
	source KeySource
}

// keyring holds the keys gathered for one message. It is never kept: a key
// attached to a message vouches for that message alone.
type keyring struct {
	keys []foundKey
}

func (k *keyring) add(source KeySource, data []byte) {
	if len(data) > maxKeySize {
		return
	}
	for _, entity := range readKeys(data) {
		if len(k.keys) < maxKeys {
			k.keys = append(k.keys, foundKey{entity: entity, source: source})
		}
	}
}

// readKeys reads the keys of data, armored or not. What cannot be read is
// left out.
func readKeys(data []byte) (keys openpgp.EntityList) {
	defer func() {
		if recover() != nil {
			keys = nil
		}
	}()
	keys, _ = openpgp.ReadKeyRing(bytes.NewReader(dearmor(data)))

	return keys
}

// messageKeys gathers the keys a message carries.
func messageKeys(email *mailmsg.Message) *keyring {
	keys := &keyring{}

	root := email.RawTree()
	keys.addAttached(&root)

	// Autocrypt: addr=...; prefer-encrypt=...; keydata=<base64>
	for _, value := range email.Header["Autocrypt"] {
		for attribute := range strings.SplitSeq(value, ";") {
			name, data, _ := strings.Cut(attribute, "=")
			if strings.TrimSpace(name) != "keydata" {
				continue
			}
			data = strings.Join(strings.Fields(data), "")
			if key, err := base64.StdEncoding.DecodeString(data); err == nil {
				keys.add(SourceAutocrypt, key)
			}
		}
	}

	return keys
}

func (k *keyring) addAttached(e *mailmsg.RawEntity) {
	for i := range e.Children {
		k.addAttached(&e.Children[i])
	}
	if len(e.Children) > 0 || len(e.Raw) > 2*maxKeySize {
		return
	}
	named := e.MediaType == "application/pgp-keys" || strings.HasSuffix(strings.ToLower(e.Filename), ".asc")
	if !named && !bytes.Contains(e.RawBody, []byte(armorPublicKey)) {
		return
	}
	if data := e.Payload(); e.MediaType == "application/pgp-keys" || bytes.Contains(data, []byte(armorPublicKey)) {
		k.add(SourceAttached, data)
	}
}

// find returns the key a signature names as its issuer: the entity, and which
// of its keys signed.
func (k *keyring) find(sig *packet.Signature) (found *foundKey, signing *packet.PublicKey) {
	for i := range k.keys {
		if pub := issuerKey(k.keys[i].entity, sig); pub != nil {
			return &k.keys[i], pub
		}
	}

	return nil, nil
}

func issuerKey(entity *openpgp.Entity, sig *packet.Signature) *packet.PublicKey {
	if sig.CheckKeyIdOrFingerprint(entity.PrimaryKey) {
		return entity.PrimaryKey
	}
	for i := range entity.Subkeys {
		if sig.CheckKeyIdOrFingerprint(entity.Subkeys[i].PublicKey) {
			return entity.Subkeys[i].PublicKey
		}
	}

	return nil
}

// lenient accepts every algorithm go-crypto knows: a weak one is reported as
// such, rather than as a signature that does not verify.
func lenient(now time.Time) *packet.Config {
	return &packet.Config{
		Time:                        func() time.Time { return now },
		MinRSABits:                  512,
		RejectPublicKeyAlgorithms:   map[packet.PublicKeyAlgorithm]bool{},
		RejectHashAlgorithms:        map[crypto.Hash]bool{},
		RejectMessageHashAlgorithms: map[crypto.Hash]bool{},
		RejectCurves:                map[packet.Curve]bool{},
	}
}

func (v *Verifier) checkPGP(_ context.Context, s *Signature, keys *keyring) {
	if s.Structure == StructureFile && s.File == "" {
		s.Status = StatusUnverifiable
		s.problem(CodeFile, "no attached file bears the name of this signature")
		return
	}
	signed, data, err := s.pgpParts()
	if err != nil {
		s.unsupported(err.Error())
		return
	}

	sig, err := readSignature(data, keys)
	if err != nil {
		s.unsupported(err.Error())
		return
	}
	s.SignedAt = sig.CreationTime
	s.KeyID = signatureKeyID(sig)
	s.setHash(sig.Hash)

	found, pub := keys.find(sig)
	if found == nil {
		s.Status = StatusUnverifiable
		s.problem(CodeNoKey, "")
		return
	}
	s.Signer = pgpSigner(found, pub, sig.CreationTime)

	// The arithmetic comes first and on its own, so that nothing said below
	// about the key can be taken for an altered message.
	var matched []byte
	for _, form := range signed {
		hash, hashErr := sig.PrepareVerify()
		if hashErr != nil {
			s.unsupported(hashErr.Error())
			return
		}
		hash.Write(form)
		if err = pub.VerifySignature(hash, sig); err == nil {
			matched = form
			break
		}
	}
	var unsupported pgperrors.UnsupportedError
	switch {
	case errors.As(err, &unsupported):
		s.unsupported(err.Error())
		return
	case err != nil && s.Structure == StructureFile:
		s.Status = StatusUnverifiable
		s.problem(CodeFile, "the signature does not match the file as it arrived")
		return
	case err != nil:
		s.Status = StatusInvalid
		return
	}

	s.Status = StatusValid
	v.checkPGPKey(s, sig, found.entity, pub, matched)
}

// pgpParts returns the forms of what an OpenPGP signature covers, and its
// packets.
func (s *Signature) pgpParts() (signed [][]byte, data []byte, err error) {
	switch s.Structure {
	case StructureInline:
		block, _ := clearsign.Decode(s.signed)
		if block == nil {
			return nil, nil, errors.New("the signed block could not be read")
		}
		if data, err = io.ReadAll(block.ArmoredSignature.Body); err != nil {
			return nil, nil, errors.New("the signature block could not be read")
		}
		return [][]byte{block.Bytes}, data, nil
	case StructureFile:
		return fileForms(s.signed), dearmor(s.data), nil
	}

	return [][]byte{canonical(s.signed)}, dearmor(s.data), nil
}

// readSignature returns the signature of data to check: the first whose key
// we have, or the first one.
func readSignature(data []byte, keys *keyring) (*packet.Signature, error) {
	var first *packet.Signature
	var firstErr error

	packets := packet.NewReader(bytes.NewReader(data))
	for range maxSignatures {
		p, err := packets.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			firstErr = err
			break
		}
		sig, ok := p.(*packet.Signature)
		if !ok {
			continue
		}
		if found, _ := keys.find(sig); found != nil {
			return sig, nil
		}
		if first == nil {
			first = sig
		}
	}
	if first == nil {
		if firstErr == nil {
			firstErr = errors.New("it holds no signature of a known version")
		}
		return nil, firstErr
	}

	return first, nil
}

// checkPGPKey says what is wrong with the key of a signature that verifies.
func (v *Verifier) checkPGPKey(s *Signature, sig *packet.Signature, entity *openpgp.Entity, pub *packet.PublicKey, signed []byte) {
	now := v.now()

	if bits, err := pub.BitLength(); isWeakPGPKey(pub, bits, err) {
		s.problem(CodeWeak, s.Signer.Algorithm)
	}

	// go-crypto checks here that the key was allowed to sign at the time, a
	// subkey being bound to its primary key by both sides. Without that, the
	// name on the key says nothing of who signed.
	var raw bytes.Buffer
	err := sig.Serialize(&raw)
	if err == nil {
		_, _, err = openpgp.VerifyDetachedSignature(openpgp.EntityList{entity}, bytes.NewReader(signed), &raw, lenient(now))
	}
	switch {
	case err == nil:
	case errors.Is(err, pgperrors.ErrSignatureExpired):
		s.problem(CodeSignatureExpired, "")
	case errors.Is(err, pgperrors.ErrKeyRevoked):
	case errors.Is(err, pgperrors.ErrKeyExpired):
		s.problem(CodeKeyExpired, "it had already expired when the message was signed")
		return
	default:
		s.Status = StatusUnverifiable
		s.problem(CodeKeyRejected, err.Error())
		return
	}

	_, usable := entity.SigningKeyById(now, pub.KeyId, lenient(now))
	switch {
	case entity.Revoked(now) || errors.Is(err, pgperrors.ErrKeyRevoked):
		s.problem(CodeKeyRevoked, "")
	case !usable:
		s.problem(CodeKeyExpired, "")
	}
}

func isWeakPGPKey(pub *packet.PublicKey, bits uint16, err error) bool {
	switch pub.PubKeyAlgo {
	case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSASignOnly:
		return err == nil && bits < minRSABits
	case packet.PubKeyAlgoDSA:
		return true
	}

	return false
}

func signatureKeyID(sig *packet.Signature) string {
	if len(sig.IssuerFingerprint) > 0 {
		return strings.ToUpper(hex.EncodeToString(sig.IssuerFingerprint))
	}
	if sig.IssuerKeyId != nil {
		return fmt.Sprintf("%016X", *sig.IssuerKeyId)
	}

	return ""
}

// pgpSigner describes the owner of a key. Only the user IDs the key itself
// certified count: anyone can append another to a public key.
func pgpSigner(key *foundKey, pub *packet.PublicKey, at time.Time) *Signer {
	signer := &Signer{
		Fingerprint: strings.ToUpper(hex.EncodeToString(key.entity.PrimaryKey.Fingerprint)),
		Algorithm:   pgpAlgorithm(pub),
		Source:      key.source,
	}
	for _, identity := range key.entity.Identities {
		if identity.UserId == nil {
			continue
		}
		if _, err := identity.LatestValidSelfCertification(at, lenient(at)); err != nil {
			continue
		}
		address := identity.UserId.Email
		if address == "" {
			// A user ID may be a bare address.
			if parsed, err := mail.ParseAddress(identity.Name); err == nil {
				address = parsed.Address
			}
		}
		if address != "" {
			signer.Addresses = append(signer.Addresses, address)
		}
	}
	slices.Sort(signer.Addresses)
	if _, primary := key.entity.PrimaryIdentity(at, lenient(at)); primary != nil && primary.UserId != nil {
		signer.Name = primary.UserId.Name
	}

	return signer
}

func pgpAlgorithm(pub *packet.PublicKey) string {
	switch pub.PubKeyAlgo {
	case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSASignOnly, packet.PubKeyAlgoRSAEncryptOnly:
		bits, _ := pub.BitLength()
		return fmt.Sprintf("RSA %d", bits)
	case packet.PubKeyAlgoDSA:
		bits, _ := pub.BitLength()
		return fmt.Sprintf("DSA %d", bits)
	case packet.PubKeyAlgoECDSA:
		curve, _ := pub.Curve()
		return strings.TrimSpace("ECDSA " + string(curve))
	case packet.PubKeyAlgoEdDSA, packet.PubKeyAlgoEd25519:
		return "Ed25519"
	case packet.PubKeyAlgoEd448:
		return "Ed448"
	}

	return fmt.Sprintf("algorithm %d", pub.PubKeyAlgo)
}
