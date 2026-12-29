"""Makes the timestamps in this folder again, with the openssl command.

`events` and its seals were written by this crate and stay as they are. The
private keys are thrown away.
"""

import base64
import hashlib
import json
import pathlib
import subprocess
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
# What the tests ask for in `reply-*.der`.
DIGEST = hashlib.sha256(b"checkpoint").digest()
NONCE = b"ABCDEFGH"
VALID = ["-not_before", "20260101000000Z", "-not_after", "20560101000000Z"]


def openssl(*arguments, data=None):
    done = subprocess.run(["openssl", *map(str, arguments)], input=data, capture_output=True)
    assert done.returncode == 0, done.stderr.decode()
    return done.stdout


def der(tag, *parts):
    body = b"".join(parts)
    size = len(body)
    length = bytes([size]) if size < 128 else b"\x82" + size.to_bytes(2, "big")
    return bytes([tag]) + length + body


SHA256 = der(0x30, bytes.fromhex("0609608648016503040201"), b"\x05\x00")


def query(digest, nonce):
    imprint = der(0x30, SHA256, der(4, digest))
    return der(0x30, b"\x02\x01\x01", imprint, der(2, nonce), b"\x01\x01\xff")


def info(digest, time, extensions=b""):
    imprint = der(0x30, SHA256, der(4, digest))
    policy, serial = bytes.fromhex("06042a030401"), b"\x02\x01\x07"
    return der(0x30, b"\x02\x01\x01", policy, imprint, serial, der(0x18, time.encode()), extensions)


class Certificates:
    def __init__(self, folder):
        self.folder = folder

    def make(self, name, kind, extensions, signer=None, valid=VALID):
        path = self.folder / name
        openssl("genpkey", *kind, "-out", f"{path}.key")
        openssl("req", "-new", "-key", f"{path}.key", "-subj", f"/CN={name}", "-out", f"{path}.csr")
        (self.folder / "ext").write_text(extensions)
        by = self.folder / (signer or name)
        issuer = ["-CA", f"{by}.crt", "-CAkey", f"{by}.key"] if signer else ["-key", f"{path}.key"]
        openssl("x509", "-req", "-in", f"{path}.csr", *issuer, "-sha256", *valid,
                "-extfile", self.folder / "ext", "-out", f"{path}.crt")

    def sign(self, name, text, *more):
        """A token that says `text`, whatever it is."""
        path = self.folder / name
        return openssl("cms", "-sign", "-binary", "-nodetach", "-cades", "-md", "sha256",
                       "-econtent_type", "1.2.840.113549.1.9.16.1.4", "-signer", f"{path}.crt",
                       "-inkey", f"{path}.key", "-outform", "DER", *more, data=text)

    def reply(self, name, asked, digest, certificate, chain=None):
        """What openssl answers as an authority."""
        path = self.folder / name
        (self.folder / "serial").write_text("01\n")
        config = (
            f"[t]\nserial={self.folder}/serial\ndefault_policy=1.2.3.4.1\ndigests=sha256\n"
            f"accuracy=secs:1\nordering=yes\ntsa_name=yes\ness_cert_id_alg={certificate}\n"
            f"signer_digest={digest}\n"
        )
        (self.folder / "ts.cnf").write_text(config)
        (self.folder / "query").write_bytes(asked)
        chain = ["-chain", self.folder / f"{chain}.crt"] if chain else []
        return openssl("ts", "-reply", "-config", self.folder / "ts.cnf", "-section", "t",
                       "-queryfile", self.folder / "query", "-signer", f"{path}.crt",
                       "-inkey", f"{path}.key", *chain)


def main(folder):
    made = Certificates(folder)
    rsa = ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]
    curve = lambda name: ["-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{name}"]
    authority = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n"
    stamping = "keyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\n"
    made.make("root", rsa, authority)
    made.make("other-root", curve("P-256"), authority)
    made.make("between", curve("P-256"), authority, "root")
    made.make("rsa", rsa, stamping, "root")
    made.make("p256", curve("P-256"), stamping, "root")
    made.make("p384", curve("P-384"), stamping, "between")
    made.make("web", curve("P-256"), stamping.replace("timeStamping", "serverAuth"), "root")
    past = ["-not_before", "20200101000000Z", "-not_after", "20210101000000Z"]
    made.make("past", curve("P-256"), stamping, "root", past)
    for name in ["root", "other-root"]:
        (HERE / f"{name}.crt").write_bytes((folder / f"{name}.crt").read_bytes())

    write = lambda name, data: (HERE / f"{name}.der").write_bytes(data)
    asked = query(DIGEST, NONCE)
    write("reply-rsa", made.reply("rsa", asked, "sha256", "sha256"))
    # An older way to name the certificate, and one in between.
    write("reply-p384", made.reply("p384", asked, "sha384", "sha1", "between"))
    # This authority does not know the algorithm.
    unknown = asked.replace(bytes.fromhex("608648016503040201"), bytes.fromhex("608648016503040208"))
    write("reply-refused", made.reply("rsa", unknown, "sha256", "sha256"))

    now = "20270115080000Z"
    write("token-web", made.sign("web", info(DIGEST, now)))
    write("token-past", made.sign("past", info(DIGEST, now)))
    write("token-in-past", made.sign("past", info(DIGEST, "20200601000000Z")))
    one = lambda critical: der(0xA1, der(0x30, bytes.fromhex("06022a03"), critical, b"\x04\x00"))
    write("token-critical", made.sign("p256", info(DIGEST, now, one(b"\x01\x01\xff"))))
    write("token-extended", made.sign("p256", info(DIGEST, now, one(b""))))

    # The log is from 2027-01-15 08:00:00, one event per second.
    lines = (HERE / "events.checkpoints").read_text().splitlines()
    times = ["20270115080004Z", "20270115080148.5Z"]
    with open(HERE / "events.anchors", "w") as out:
        for line, time in zip(lines, times, strict=True):
            digest = hashlib.sha256(line.encode())
            token = made.sign("p256", info(digest.digest(), time))
            receipt = {
                "contract_version": json.loads(line)["seal"]["contract_version"],
                "anchor": "rfc3161",
                "size": json.loads(line)["seal"]["size"],
                "checkpoint": digest.hexdigest(),
                "proof": base64.b64encode(token).decode(),
            }
            out.write(json.dumps(receipt, separators=(",", ":")) + "\n")


with tempfile.TemporaryDirectory() as folder:
    main(pathlib.Path(folder))
