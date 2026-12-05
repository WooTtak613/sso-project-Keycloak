import io
import json
import math
import os
import re
import subprocess
import numpy as np
import soundfile as sf
from core import MAX_SECONDS, ROOT

FORMATS = {
    "mp3": {"mp3"},
    "flac": {"flac"},
    "wav": {"wav"},
    "ogg": {"ogg"},
    "m4a": {"mov"},
    "mp4": {"mov"},
    "mov": {"mov"},
    "webm": {"matroska"},
    "mkv": {"matroska"},
}
CODECS = {
    "mp3",
    "aac",
    "opus",
    "vorbis",
    "flac",
    "alac",
    "pcm_s16le",
    "pcm_s24le",
    "pcm_s32le",
    "pcm_f32le",
    "pcm_f64le",
    "pcm_u8",
    "pcm_s16be",
    "pcm_s24be",
}
ALLOWED_FORMATS = "mp3,flac,wav,ogg,mov,matroska,webm,m4a,mp4,3gp,3g2,mj2"
RATE = 16000
WINDOW = 64600
MAX_ANALYSIS_SAMPLES = 60 * RATE
MAX_HOP = 2 * RATE


def jailed(binary, path, args, output, max_bytes):
    command = [
        "/usr/bin/prlimit",
        "--cpu=55",
        "--as=2147483648",
        "--fsize=" + str(max_bytes),
        "--nofile=96",
        "--core=0",
        "--",
        "/usr/bin/bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--ro-bind",
        str(ROOT / "tools/ffmpeg-9.1/bin" / binary),
        "/decoder",
        "--ro-bind",
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/lib/x86_64-linux-gnu/libc.so.6",
        "--ro-bind",
        "/lib/x86_64-linux-gnu/libm.so.6",
        "/lib/x86_64-linux-gnu/libm.so.6",
        "--ro-bind",
        "/lib/x86_64-linux-gnu/libpthread.so.0",
        "/lib/x86_64-linux-gnu/libpthread.so.0",
        "--ro-bind",
        "/lib64/ld-linux-x86-64.so.2",
        "/lib64/ld-linux-x86-64.so.2",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--ro-bind",
        str(path),
        "/input",
        "--",
        "/decoder",
        "-v",
        "error",
        "-protocol_whitelist",
        "file,pipe",
        "-format_whitelist",
        ALLOWED_FORMATS,
        "-threads",
        "1",
        "-probesize",
        "5000000",
        "-analyzeduration",
        "5000000",
        *args,
    ]
    with output.open("wb") as f:
        result = subprocess.run(
            command,
            stdout=f,
            stderr=subprocess.DEVNULL,
            timeout=65,
            env={"LANG": "C", "PATH": "/usr/bin", "OPENBLAS_NUM_THREADS": "1"},
        )
    if result.returncode or output.stat().st_size >= max_bytes:
        raise ValueError("미디어를 안전하게 읽을 수 없거나 처리 한도를 넘었습니다.")


def normalize(original, ext):
    probe = original.parent / "probe"
    jailed(
        "ffprobe",
        original,
        [
            "-show_entries",
            "format=format_name,duration:stream=codec_name,codec_type,duration",
            "-of",
            "json",
            "/input",
        ],
        probe,
        65536,
    )
    info = json.loads(probe.read_bytes())
    fmt = info.get("format", {})
    streams = info.get("streams", [])
    if (
        not FORMATS[ext].intersection(fmt.get("format_name", "").split(","))
        or len(streams) > 32
    ):
        raise ValueError("파일 내용과 확장자가 일치하지 않습니다.")
    first = next((s for s in streams if s.get("codec_type") == "audio"), {})
    if first.get("codec_name") not in CODECS:
        raise ValueError("지원되는 음성 트랙이 없습니다.")
    if fmt.get("duration") in (None, "N/A") and any(
        s.get("duration") in (None, "N/A") for s in streams
    ):
        raise ValueError("미디어 전체 길이를 확인할 수 없습니다.")
    for s in [fmt, *streams]:
        duration = s.get("duration")
        if duration and duration != "N/A" and not 0 <= float(duration) <= MAX_SECONDS:
            raise ValueError("미디어 길이는 최대 10분입니다.")
    pcm = original.parent / "voice.pcm"
    jailed(
        "ffmpeg",
        original,
        [
            "-nostdin",
            "-xerror",
            "-i",
            "/input",
            "-map",
            "0:a:0",
            "-vn",
            "-sn",
            "-dn",
            "-t",
            "601",
            "-ac",
            "1",
            "-ar",
            str(RATE),
            "-threads",
            "1",
            "-f",
            "s16le",
            "pipe:1",
        ],
        pcm,
        2 * RATE * 601 + 16,
    )
    n = pcm.stat().st_size // 2
    if not 0 < n <= RATE * MAX_SECONDS:
        raise ValueError("음성이 비어 있거나 10분을 초과합니다.")
    samples = np.fromfile(pcm, dtype="<i2")
    flac = io.BytesIO()
    sf.write(flac, samples, RATE, format="FLAC", subtype="PCM_16")
    return (
        samples[:MAX_ANALYSIS_SAMPLES].astype(np.float32) / 32768.0,
        n,
        flac.getvalue(),
    )


class Detector:
    def __init__(self):
        gpu = os.environ.get("PROJECTSSO_GPU_UUID")
        if gpu:
            if (
                not re.fullmatch(
                    r"GPU-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", gpu
                )
                or os.environ.get("CUDA_VISIBLE_DEVICES") != gpu
            ):
                raise RuntimeError("GPU selection does not match the configured card")
        else:
            os.environ["CUDA_VISIBLE_DEVICES"] = ""
        os.environ.update(
            HF_HOME=str(ROOT / "hf"),
            HF_HUB_OFFLINE="1",
            TRANSFORMERS_OFFLINE="1",
            HF_HUB_DISABLE_TELEMETRY="1",
            TOKENIZERS_PARALLELISM="false",
        )
        import torch
        import sys

        sys.path.insert(0, str(ROOT))
        from model.modeling_antispoofing import DF_Arena_1B_Antispoofing

        self.device = "cuda:0" if gpu else "cpu"
        if gpu:
            if not torch.cuda.is_available() or torch.cuda.device_count() != 1:
                raise RuntimeError("Configured CUDA device is unavailable")
            props = torch.cuda.get_device_properties(0)
            if str(props.uuid).lower().removeprefix("gpu-") != gpu[4:]:
                raise RuntimeError("Visible GPU UUID differs from the requested card")
            size = props.total_memory
            torch.cuda.set_per_process_memory_fraction(min(1.0, 8 * 2**30 / size), 0)
            torch.backends.cuda.matmul.fp32_precision = "ieee"
            torch.backends.cudnn.conv.fp32_precision = "ieee"
            torch.backends.cudnn.benchmark = False
        torch.set_num_threads(4)
        self.torch = torch
        model, info = DF_Arena_1B_Antispoofing.from_pretrained(
            str(ROOT / "model"), local_files_only=True, output_loading_info=True
        )
        if any(
            info.get(k)
            for k in (
                "missing_keys",
                "unexpected_keys",
                "mismatched_keys",
                "error_msgs",
            )
        ):
            raise RuntimeError("checkpoint parameter mismatch")
        self.model = model.to(self.device).eval()

    def warmup(self):
        self.predict(np.zeros(WINDOW, dtype=np.float32))

    def predict(self, wave):
        with self.torch.inference_mode():
            x = self.model.feature_extractor(wave)["input_values"]
            p = (
                self.model(input_values=x.to(self.device))["logits"]
                .softmax(-1)[0]
                .tolist()
            )
        if len(p) != 2 or not all(math.isfinite(v) for v in p):
            raise ValueError("모델 출력이 유효하지 않습니다.")
        return {self.model.config.id2label[i]: v for i, v in enumerate(p)}

    def analyze(self, wave):
        length = min(len(wave), MAX_ANALYSIS_SAMPLES)
        if length == 0:
            raise ValueError("분석할 음성이 없습니다.")
        last_start = max(0, length - WINDOW)
        # Spread full windows evenly, with the last ending exactly at the cutoff.
        intervals = math.ceil(last_start / MAX_HOP)
        segments = []
        for i in range(intervals + 1):
            start = i * last_start // max(1, intervals)
            end = min(start + WINDOW, length)
            segments.append(
                dict(
                    start_sample=start,
                    end_sample=end,
                    scores=self.predict(wave[start:end]),
                )
            )
        means = {
            label: sum(segment["scores"][label] for segment in segments) / len(segments)
            for label in ("spoof", "bonafide")
        }
        return means, segments
