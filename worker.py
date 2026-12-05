import fcntl
import json
import os
import secrets
import shutil
import stat
import tempfile
import threading
import time
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from core import (
    JOBS,
    PRIVATE,
    ROOT,
    REV,
    b64,
    canonical,
    db,
    discard,
    finish_result,
    purge,
    sha,
    unb64,
)
import av
import media
from languages import job_error


def public_key(jwk):
    if jwk.get("kty") != "RSA" or set(jwk) - {"kty", "n", "e", "alg", "ext", "key_ops"}:
        raise ValueError()
    n = int.from_bytes(unb64(jwk["n"]), "big")
    e = int.from_bytes(unb64(jwk["e"]), "big")
    if e != 65537 or n.bit_length() != 3072:
        raise ValueError()
    return rsa.RSAPublicNumbers(e, n).public_key()


def chunk_path(job, i):
    return JOBS / job / ("chunk-%d" % i)


def decrypt_chunk(key, id, i):
    data = chunk_path(id, i).read_bytes()
    return AESGCM(key).decrypt(data[:12], data[12:], ("%s:%d" % (id, i)).encode())


def seal(key, job, index, data):
    iv = secrets.token_bytes(12)
    temp = JOBS / job / "incoming"
    temp.write_bytes(
        iv + AESGCM(key).encrypt(iv, data, ("%s:%d" % (job, index)).encode())
    )
    temp.replace(chunk_path(job, index))


def signing():
    path = PRIVATE / "signing.ed25519"
    if not path.exists():
        private = ed25519.Ed25519PrivateKey.generate()
        with tempfile.NamedTemporaryFile(dir=PRIVATE, delete=False) as tmp:
            tmp.write(private.private_bytes_raw())
            tmp.flush()
            os.fsync(tmp.fileno())
        try:
            os.link(tmp.name, path)
        except FileExistsError:
            pass
        finally:
            os.unlink(tmp.name)
    private = ed25519.Ed25519PrivateKey.from_private_bytes(path.read_bytes())
    raw = private.public_key().public_bytes_raw()
    public = PRIVATE / "signing.public"
    if not public.exists() or public.read_text() != b64(raw):
        with tempfile.NamedTemporaryFile(dir=PRIVATE, delete=False, mode="w") as tmp:
            tmp.write(b64(raw))
        os.replace(tmp.name, public)
    return private


class Worker:
    def __init__(self):
        self.keys = {}
        self.stop = threading.Event()
        self.wake = threading.Event()
        self.detector = None

    def start(self):
        self.lock = (PRIVATE / "uploader.lock").open("ab")
        fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if os.environ.get("PROJECTSSO_GPU_UUID"):
            self.detector = media.Detector()
            # Exercise the real FP32 path before accepting the first upload.
            self.detector.warmup()
            print(
                "DF Arena ready on",
                self.detector.torch.cuda.get_device_name(0),
                flush=True,
            )
        self.signer = signing()
        self.scratch = Path("/dev/shm") / (
            "projectsso-" + str(os.getuid()) + "-" + sha(str(ROOT).encode())[:12]
        )
        self.scratch.mkdir(mode=0o700, exist_ok=True)
        info = self.scratch.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
        ):
            raise RuntimeError("unsafe temporary directory")
        for p in self.scratch.iterdir():
            if p.name.startswith("job-"):
                shutil.rmtree(p)
        with db(True) as c:
            c.execute(
                "UPDATE jobs SET state='failed',reserved=0,error='restart' WHERE state IN ('uploading','queued','processing')"
            )
            keep = {r[0] for r in c.execute("SELECT id FROM jobs WHERE state='done'")}
            for p in JOBS.iterdir():
                if p.is_dir() and p.name not in keep:
                    shutil.rmtree(p)
        purge()
        self.migrate_audio()
        self.thread = threading.Thread(target=self.run, daemon=True, name="df-arena")
        self.thread.start()

    def migrate_audio(self):
        # Only previously completed, verified ciphertext is imported. Repeatable after interruption.
        with db() as c:
            if c.execute("PRAGMA auto_vacuum").fetchone()[0] == 0:
                # Upgrade the original small metadata DB before importing the first audio.
                c.execute("PRAGMA auto_vacuum=INCREMENTAL")
                c.execute("VACUUM")
            rows = c.execute(
                "SELECT id,report,sig FROM jobs WHERE state='done' AND audio_removed=0"
            ).fetchall()
        for row in rows:
            jid = row["id"]
            if len(jid) != 32 or any(v not in "0123456789abcdef" for v in jid):
                raise ValueError("Invalid stored identifier")
            old = JOBS / jid / "voice.enc"
            if not old.exists():
                with db() as c:
                    if not c.execute(
                        "SELECT 1 FROM stored_audio WHERE job_id=?", (jid,)
                    ).fetchone():
                        raise RuntimeError("Stored audio unavailable")
                continue
            raw = unb64(row["report"])
            self.signer.public_key().verify(unb64(row["sig"]), raw)
            report = json.loads(raw)
            data = old.read_bytes()
            if report["id"] != jid or sha(data) != report["cipher_sha256"]:
                raise ValueError("Stored audio integrity mismatch")
            with db(True) as c:
                c.execute("INSERT OR IGNORE INTO stored_audio VALUES(?,?)", (jid, data))
                if (
                    sha(
                        c.execute(
                            "SELECT ciphertext FROM stored_audio WHERE job_id=?", (jid,)
                        ).fetchone()[0]
                    )
                    != report["cipher_sha256"]
                ):
                    raise ValueError("Stored audio copy mismatch")
            old.unlink()

    def close(self):
        self.stop.set()
        self.wake.set()
        self.thread.join()
        self.detector = None
        self.lock.close()

    def clean(self):
        with db(True) as c:
            now = int(time.time())
            stale = c.execute(
                "SELECT id FROM jobs WHERE state='uploading' AND updated<?",
                (now - 900,),
            ).fetchall()
            for row in stale:
                self.keys.pop(row["id"], None)
                discard(c, row)
            c.execute(
                "DELETE FROM jobs WHERE state='failed' AND updated<?", (now - 86400,)
            )
        purge()
        with db() as c:
            if c.execute("PRAGMA freelist_count").fetchone()[0] > 0:
                c.execute("PRAGMA incremental_vacuum(512)").fetchall()

    def process(self, job, key):
        id = job["id"]
        with tempfile.TemporaryDirectory(prefix="job-", dir=self.scratch) as tmp:
            source = Path(tmp) / "source"
            with source.open("wb") as f:
                for i in range(job["chunks"]):
                    f.write(decrypt_chunk(key, id, i))
            if source.stat().st_size != job["size"]:
                raise ValueError("전송 크기가 다릅니다.")
            av.scan(source)
            wave, n, flac = media.normalize(
                source, job["name"].rsplit(".", 1)[1].lower()
            )
        with db() as c:
            jwk = json.loads(
                c.execute(
                    "SELECT pub FROM users WHERE sub=?", (job["sub"],)
                ).fetchone()[0]
            )
        dek = secrets.token_bytes(32)
        iv = secrets.token_bytes(12)
        wrap = public_key(jwk).encrypt(
            dek,
            padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None
            ),
        )
        ciphertext = AESGCM(dek).encrypt(iv, flac, id.encode())
        audio_hash = sha(flac)
        del flac, dek, key
        for i in range(job["chunks"]):
            chunk_path(id, i).unlink()
        if self.detector is None:
            self.detector = media.Detector()
        scores, segments = self.detector.analyze(wave)
        analyzed = len(wave)
        del wave
        report = dict(
            version=3,
            owner_sha256=sha(job["sub"].encode()),
            id=id,
            name=job["name"],
            created=job["created"],
            rate=media.RATE,
            duration_samples=n,
            analyzed_samples=analyzed,
            window_samples=media.WINDOW,
            segments=segments,
            model="Speech-Arena-2025/DF_Arena_1B_V_1",
            revision=REV,
            scores=scores,
            label=max(scores, key=scores.get),
            audio_sha256=audio_hash,
            cipher_sha256=sha(ciphertext),
            wrapped_key=b64(wrap),
            iv=b64(iv),
        )
        raw = canonical(report)
        finish_result(job, b64(raw), b64(self.signer.sign(raw)), ciphertext)

    def run(self):
        try:
            self.run_jobs()
        except Exception as exc:
            print(
                "작업 큐 복구를 위해 서비스를 재시작합니다.",
                type(exc).__name__,
                flush=True,
            )
            os._exit(1)

    def run_jobs(self):
        while not self.stop.is_set():
            self.clean()
            with db(True) as c:
                job = c.execute(
                    "SELECT * FROM jobs WHERE state='queued' ORDER BY seq LIMIT 1"
                ).fetchone()
                if job:
                    c.execute(
                        "UPDATE jobs SET state='processing' WHERE id=?", (job["id"],)
                    )
            if not job:
                self.wake.wait(15)
                self.wake.clear()
                continue
            try:
                self.process(job, self.keys.pop(job["id"]))
            except Exception as exc:
                # Store a known reason only. Decoder/model errors can contain paths.
                msg = (
                    job_error(str(exc)) if type(exc) is ValueError else "analysisFailed"
                )
                with db(True) as c:
                    current = c.execute(
                        "SELECT state FROM jobs WHERE id=?", (job["id"],)
                    ).fetchone()
                    if current and current[0] == "processing":
                        shutil.rmtree(JOBS / job["id"], ignore_errors=True)
                        c.execute(
                            "UPDATE jobs SET state='failed',reserved=0,error=?,updated=? WHERE id=?",
                            (msg, int(time.time()), job["id"]),
                        )
                        c.execute(
                            "DELETE FROM jobs WHERE sub=? AND state='failed' AND id NOT IN (SELECT id FROM jobs WHERE sub=? AND state='failed' ORDER BY seq DESC LIMIT 10)",
                            (job["sub"], job["sub"]),
                        )
                print("검사 작업 실패", type(exc).__name__, flush=True)
