"""Russian and English. The Russian text in the code is the message id; `tr()` returns the English text
when the current language is "en", and the Russian text otherwise (or when there is no translation).

The language is per thread: the API sets it for each request from the panel's X-Unikop-Lang header,
the command line from settings.language in config.json. Keep the %-placeholders of a message in its
translation: tests/test_i18n.py checks that every message in the code has one and that they match.
"""
import re
import threading

LANGUAGES = ("ru", "en")
_CYR = re.compile("[а-яА-ЯёЁ]")
DEFAULT = "ru"
_state = threading.local()


def set_language(lang):
    _state.lang = lang if lang in LANGUAGES else DEFAULT


def language():
    return getattr(_state, "lang", DEFAULT)


def tr(text):
    if language() == "en":
        from .i18n_en import EN
        return EN.get(text, text)
    return text


_PH = re.compile(r"%[-#0 +]*\d*(?:\.\d+)?[sdirf]")
_templates = None


def _compile(reverse=False):
    """Messages with placeholders as patterns: (literal prefix, regex, English with the same placeholders).
    reverse: the English as the pattern and the Russian as the result."""
    from .i18n_en import EN
    out = []
    for ru, en in EN.items():
        src, dst = (en, ru) if reverse else (ru, en)
        parts = _PH.split(src.replace("%%", "\0"))
        if len(parts) < 2:
            continue
        rx = "(.+?)".join(re.escape(p.replace("\0", "%")) for p in parts)
        out.append((parts[0].replace("\0", "%"), re.compile(rx + r"\Z", re.S), dst))
    return out


_ru_templates = None


def to_russian(text):
    """A message composed in the current language, back in Russian (the message id), for text unikop keeps
    on disk and shows later, perhaps in the other language: translate_line() then shows it in that one.
    0.4.6: a subscription error saved while the panel was English stayed English in a Russian panel,
    and the other way round. Text that matches no message comes back unchanged."""
    if language() != "en" or not text:
        return text
    global _ru_templates
    from .i18n_en import EN
    if _ru_templates is None:
        _ru_templates = _compile(reverse=True)
    exact = {v: k for k, v in EN.items()}

    def one(part):
        if part in exact:
            return exact[part]
        for prefix, rx, ru in _ru_templates:
            if part.startswith(prefix):
                m = rx.match(part)
                if m:
                    vals = iter(m.groups())
                    return _PH.sub(lambda _m: next(vals, ""), ru.replace("%%", "\0")).replace("\0", "%")
        return None

    whole = one(text)
    if whole is not None:
        return whole
    parts = text.split(": ")
    done = [one(p) for p in parts]
    return ": ".join(d if d is not None else p for d, p in zip(done, parts))


def translate_line(text):
    """A line unikop wrote to the journal in Russian, in the current language: the text of a message
    from the catalogue, its placeholders filled from the line. Lines that match no message, and every
    line when the language is Russian, come back unchanged. Parts joined by ": " are tried one by one."""
    if language() != "en" or not _CYR.search(text):
        return text
    global _templates
    from .i18n_en import EN
    if _templates is None:
        _templates = _compile()

    def one(part):
        if part in EN:
            return EN[part]
        for prefix, rx, en in _templates:
            if part.startswith(prefix):
                m = rx.match(part)
                if m:
                    vals = iter(m.groups())
                    return _PH.sub(lambda _m: next(vals, ""), en.replace("%%", "\0")).replace("\0", "%")
        return None

    whole = one(text)
    if whole is not None:
        return whole
    parts = text.split(": ")
    done = [one(p) for p in parts]
    return ": ".join(d if d is not None else p for d, p in zip(done, parts)) if any(d is not None for d in done) else text
