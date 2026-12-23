#!/usr/bin/env python3
"""Regenerates the signed messages of this directory with gpg and openssl.

They come from the tools a sender uses rather than from the libraries under
test. Every key is made on the spot and thrown away: nothing here is worth
keeping secret, and each run changes every file.
"""

import base64
import os
import pathlib
import re
import subprocess
import tempfile

OUT = pathlib.Path(__file__).resolve().parent
TMP = tempfile.TemporaryDirectory()
WORK = pathlib.Path(TMP.name)
ENV = {**os.environ, "GNUPGHOME": str(WORK / "gnupg"), "LC_ALL": "C"}
(WORK / "gnupg").mkdir(mode=0o700)

ENTITY = (
    b"Content-Type: text/plain; charset=utf-8\r\n"
    b"Content-Transfer-Encoding: quoted-printable\r\n"
    b"\r\n"
    b"Hello,\r\n"
    b"\r\n"
    b"This message is signed: h=C3=A9.\r\n"
    b"-- \r\n"
    b"Alice\r\n"
)


def run(*args, data=None):
    return subprocess.run(
        [str(a) for a in args], input=data, env=ENV, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ).stdout


def gpg(*args, data=None):
    return run("gpg", "--batch", "--yes", "--quiet", "--pinentry-mode", "loopback", "--passphrase", "", *args, data=data)


def crlf(data):
    return re.sub(rb"\r?\n", b"\r\n", data)


def b64(data):
    return crlf(base64.encodebytes(data)).rstrip(b"\r\n")


def write(name, content_type, body, *headers, sender="Alice <alice@example.com>"):
    head = [
        f"From: {sender}",
        "To: test@example.net",
        "Subject: Signed message",
        "Date: Tue, 01 Dec 2026 10:00:00 +0000",
        "Message-ID: <signed@example.com>",
        "MIME-Version: 1.0",
        *headers,
        f"Content-Type: {content_type}",
    ]
    (OUT / f"{name}.eml").write_bytes("\r\n".join(head).encode() + b"\r\n\r\n" + body)


def multipart(boundary, *parts):
    marker = b"--" + boundary.encode()
    return b"".join(marker + b"\r\n" + p + b"\r\n" for p in parts) + marker + b"--\r\n"


# OpenPGP


def pgp_key(uid, *args):
    gpg(*args, "--quick-generate-key", uid, "rsa2048", "sign", "never")
    return re.search(rb"^fpr:+([0-9A-F]+):", gpg("--with-colons", "--list-keys", uid), re.M).group(1).decode()


def pgp_part(sig):
    return (
        b"Content-Type: application/pgp-signature; name=\"signature.asc\"\r\n"
        b"Content-Disposition: attachment; filename=\"signature.asc\"\r\n\r\n" + crlf(sig).rstrip(b"\r\n")
    )


def pgp_signed(entity, key, *args, micalg="pgp-sha512"):
    sig = gpg("--armor", "--digest-algo", "SHA512", *args, "--local-user", key, "--detach-sign", data=entity)
    return f'multipart/signed; micalg={micalg};\r\n protocol="application/pgp-signature"; boundary=sig', multipart(
        "sig", entity, pgp_part(sig)
    )


def autocrypt(key, addr="alice@example.com"):
    data = base64.b64encode(gpg("--export", key)).decode()
    return f"Autocrypt: addr={addr}; keydata=\r\n " + "\r\n ".join(re.findall(".{1,72}", data))


alice = pgp_key("Alice <alice@example.com>")
write("pgp-autocrypt", *pgp_signed(ENTITY, alice), autocrypt(alice))
write("pgp-nokey", *pgp_signed(ENTITY, alice))
write("pgp-sha1", *pgp_signed(ENTITY, alice, "--digest-algo", "SHA1", micalg="pgp-sha1"), autocrypt(alice))
write("pgp-micalg", *pgp_signed(ENTITY, alice, micalg="pgp-sha256"), autocrypt(alice))
write("pgp-8bit", *pgp_signed(ENTITY.replace(b"quoted-printable", b"8bit").replace(b"=C3=A9", b"\xc3\xa9"), alice), autocrypt(alice))

keypart = b"Content-Type: application/pgp-keys; name=\"key.asc\"\r\n\r\n" + crlf(gpg("--armor", "--export", alice)).rstrip()
mixed = b"Content-Type: multipart/mixed; boundary=mix\r\n\r\n" + multipart("mix", ENTITY, keypart)
write("pgp-attached-key", *pgp_signed(mixed, alice))

ctype, body = pgp_signed(ENTITY, alice)
footer = b"Content-Type: text/plain\r\n\r\nYou receive this message from a list."
write("pgp-list-footer", "multipart/mixed; boundary=list",
      multipart("list", f"Content-Type: {ctype}\r\n\r\n".encode() + body.rstrip(b"\r\n"), footer), autocrypt(alice))

inline = crlf(gpg("--digest-algo", "SHA512", "--local-user", alice, "--clear-sign", data=b"Hello,\n\n- a dashed line\ntrailing   \n-- \nAlice\n"))
write("pgp-inline", "text/plain; charset=utf-8", inline, autocrypt(alice))

document = bytes(range(256)) * 4
filepart = b"Content-Type: application/octet-stream; name=\"data.bin\"\r\nContent-Disposition: attachment; filename=\"data.bin\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64(document)
for name, armor in (("asc", ["--armor"]), ("sig", [])):
    sig = gpg(*armor, "--local-user", alice, "--detach-sign", data=document)
    sigpart = f"Content-Type: application/octet-stream; name=\"data.bin.{name}\"\r\nContent-Disposition: attachment; filename=\"data.bin.{name}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n".encode() + b64(sig)
    write(f"pgp-file-{name}", "multipart/mixed; boundary=mix", multipart("mix", ENTITY, filepart, sigpart), autocrypt(alice))

expired = ("--faked-system-time", "20200101T000000")
gpg(*expired, "--quick-generate-key", "Old <old@example.com>", "rsa2048", "sign", "1y")
write("pgp-expired-key", *pgp_signed(ENTITY, "old@example.com", "--faked-system-time", "20200601T000000"),
      autocrypt("old@example.com", "old@example.com"), sender="Old <old@example.com>")

mallory = pgp_key("Mallory <mallory@example.org>")
write("pgp-other-address", *pgp_signed(ENTITY, mallory), autocrypt(mallory))

revoked = pgp_key("Revoked <revoked@example.com>")
signed = pgp_signed(ENTITY, revoked)
rev = (WORK / "gnupg/openpgp-revocs.d" / f"{revoked}.rev").read_bytes().replace(b":-----BEGIN", b"-----BEGIN")
gpg("--import", data=rev)
write("pgp-revoked-key", *signed, autocrypt(revoked, "revoked@example.com"), sender="Revoked <revoked@example.com>")

gpg("--quick-generate-key", "Bob <bob@example.net>", "future-default", "default", "never")
secret = crlf(gpg("--armor", "--trust-model", "always", "--recipient", "bob@example.net", "--encrypt", data=ENTITY)).rstrip()
write("pgp-encrypted", 'multipart/encrypted; protocol="application/pgp-encrypted"; boundary=enc', multipart(
    "enc", b"Content-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n",
    b"Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\r\n" + secret))
write("pgp-inline-encrypted", "text/plain", secret + b"\r\n")

(OUT / "alice.pgp").write_bytes(gpg("--export", alice))
(OUT / "mallory.pgp").write_bytes(gpg("--export", mallory))

# S/MIME


def cert(name, subject, issuer=None, ext="", key=("rsa:2048",), dates=("-not_before", "20190101000000Z", "-not_after", "21190101000000Z")):
    """Makes name.key and name.pem, signed by issuer or by itself."""
    (WORK / f"{name}.ext").write_text(ext)
    run("openssl", "req", "-new", "-nodes", "-newkey", *key, "-keyout", WORK / f"{name}.key", "-subj", subject, "-out", WORK / f"{name}.csr")
    signer = ["-CA", WORK / f"{issuer}.pem", "-CAkey", WORK / f"{issuer}.key"] if issuer else ["-key", WORK / f"{name}.key"]
    run("openssl", "x509", "-req", "-in", WORK / f"{name}.csr", *signer, *dates, "-sha256", "-extfile", WORK / f"{name}.ext", "-out", WORK / f"{name}.pem")


CA = "basicConstraints=critical,CA:true\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"


def leaf(addr, eku="emailProtection"):
    return f"basicConstraints=CA:false\nkeyUsage=digitalSignature\nextendedKeyUsage={eku}\nsubjectAltName=email:{addr}\nsubjectKeyIdentifier=hash\n"


ALICE = "/CN=Alice Example/emailAddress=alice@example.com"
cert("root", "/CN=Test Root CA", ext=CA)
cert("inter", "/CN=Test Mail CA", "root", ext=CA)
cert("alice", ALICE, "inter", ext=leaf("alice@example.com"))
cert("ecdsa", ALICE, "inter", ext=leaf("alice@example.com"), key=("ec", "-pkeyopt", "ec_paramgen_curve:P-256"))
cert("server", ALICE, "inter", ext=leaf("alice@example.com", "serverAuth"))
cert("mallory", "/CN=Mallory", "inter", ext=leaf("mallory@example.org"))
cert("self", ALICE, ext=leaf("alice@example.com"))
cert("old", ALICE, "inter", ext=leaf("alice@example.com"), dates=("-not_before", "20200101000000Z", "-not_after", "20210101000000Z"))


def cms(signer, *args, entity=ENTITY, chain=True):
    extra = ["-certfile", WORK / "inter.pem"] if chain else []
    return run("openssl", "cms", "-sign", "-binary", "-outform", "DER", "-md", "sha256",
               "-signer", WORK / f"{signer}.pem", "-inkey", WORK / f"{signer}.key", *extra, *args, data=entity)


def smime(name, der, entity=ENTITY):
    part = (b"Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n"
            b"Content-Disposition: attachment; filename=\"smime.p7s\"\r\n\r\n" + b64(der))
    write(name, 'multipart/signed; micalg=sha-256;\r\n protocol="application/pkcs7-signature"; boundary=sig', multipart("sig", entity, part))


def opaque(name, der, kind="signed-data"):
    write(name, f'application/pkcs7-mime; smime-type={kind}; name="smime.p7m"', b64(der) + b"\r\n",
          "Content-Transfer-Encoding: base64", 'Content-Disposition: attachment; filename="smime.p7m"')


PSS = ("-keyopt", "rsa_padding_mode:pss")
smime("smime-rsa", cms("alice"))
smime("smime-pss", cms("alice", *PSS))
smime("smime-ecdsa", cms("ecdsa"))
smime("smime-keyid", cms("alice", "-keyid"))
smime("smime-self-signed", cms("self", chain=False))
smime("smime-no-intermediate", cms("alice", chain=False))
smime("smime-server-cert", cms("server"))
smime("smime-other-address", cms("mallory"))
smime("smime-expired", cms("old"))

long = ENTITY + b"".join(b"Line %d of a body longer than one chunk.\r\n" % i for i in range(400))
opaque("smime-opaque", cms("alice", "-nodetach", "-nosmimecap"))
opaque("smime-opaque-ber", cms("alice", "-nodetach", "-stream", entity=long))
opaque("smime-opaque-keyid", cms("alice", "-nodetach", "-keyid"))
opaque("smime-encrypted", run("openssl", "cms", "-encrypt", "-binary", "-outform", "DER", "-aes256", WORK / "alice.pem", data=ENTITY), "enveloped-data")

(OUT / "root.pem").write_bytes((WORK / "root.pem").read_bytes())
TMP.cleanup()
