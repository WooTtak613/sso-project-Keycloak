import json
import re
from html import escape
from pathlib import Path

COOKIE = "__Secure-projectsso-lang"
MESSAGES = json.loads(
    (Path(__file__).resolve().parent / "static/messages.json").read_text()
)
# Old result rows and the media/scanner adapters supply these fixed reasons.
# Keep them independent of the editable bilingual catalog. New rows store the ID.
LEGACY_JOB_ERRORS = {
    "백신 업데이트 확인이 필요합니다.": "badScanUpdate",
    "백신 서명이 준비되지 않았습니다.": "badDefinitions",
    "악성코드 또는 검사 제한으로 파일을 거부했습니다.": "rejectedFile",
    "백신 검사를 완료할 수 없습니다.": "scanFailed",
    "미디어를 안전하게 읽을 수 없거나 처리 한도를 넘었습니다.": "decode",
    "파일 내용과 확장자가 일치하지 않습니다.": "mismatch",
    "지원되는 음성 트랙이 없습니다.": "track",
    "미디어 전체 길이를 확인할 수 없습니다.": "unknownLength",
    "미디어 길이는 최대 10분입니다.": "tooLong",
    "음성이 비어 있거나 10분을 초과합니다.": "badDuration",
    "모델 출력이 유효하지 않습니다.": "modelError",
    "분석할 음성이 없습니다.": "noAudio",
    "서비스가 재시작되어 다시 업로드해야 합니다.": "restart",
    "전송 크기가 다릅니다.": "sizeMismatch",
    "검사 또는 추론을 완료할 수 없습니다.": "analysisFailed",
}
JOB_ERRORS = frozenset(LEGACY_JOB_ERRORS.values())
REQUEST_ERRORS = frozenset(
    {
        "authRequired",
        "badAuth",
        "badFilename",
        "badHost",
        "badKey",
        "badLanguage",
        "badOrigin",
        "badRequest",
        "bodyLimit",
        "busy",
        "chunkMismatch",
        "chunkSize",
        "diskFull",
        "ended",
        "inProgress",
        "keyChanged",
        "keyExists",
        "keyFirst",
        "loginBusy",
        "loginExpired",
        "loginLater",
        "loginMismatch",
        "maxFile",
        "notFound",
        "reauthExpired",
        "schoolOnly",
        "timeout",
        "unfinished",
        "uploadState",
        "wrongKey",
    }
)


def preference(request):
    return "ko" if request.cookies.get(COOKIE) == "ko" else "en"


def message(key, lang, args=None):
    entry = MESSAGES[key]
    args = args or {}
    one = entry.get("one")
    template = (
        one[lang] if one and lang in one and args.get(one["arg"]) == 1 else entry[lang]
    )
    return template.format(**args)


def translate_markup(html, lang):
    def replace(match):
        plain, key = match.groups()
        text = escape(message(key, lang))
        return text if plain else f'<span data-i18n="{key}">{text}</span>'

    return re.sub(r"\[\[(!?)(\w+)\]\]", replace, html)


def request_error(detail):
    # Only application-owned message IDs reach the client. Framework errors use a generic response.
    if isinstance(detail, dict) and detail.get("key") == "rateLimit":
        wait = detail.get("wait")
        if type(wait) is int and wait >= 1:
            return "rateLimit", {"wait": wait}
    if isinstance(detail, str) and detail in REQUEST_ERRORS:
        return detail, {}
    return "requestFailed", {}


def job_error(reason):
    if isinstance(reason, str):
        if reason in JOB_ERRORS:
            return reason
        return LEGACY_JOB_ERRORS.get(reason, "analysisFailed")
    return "analysisFailed"
