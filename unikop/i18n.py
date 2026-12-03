"""Russian and English. The Russian text in the code is the message id; `tr()` returns the English text
when the current language is "en", and the Russian text otherwise (or when there is no translation).

The language is per thread: the API sets it for each request from the panel's X-Unikop-Lang header,
the command line from settings.language in config.json. Keep the %-placeholders of a message in its
translation: tests/test_i18n.py checks that every message in the code has one and that they match.
"""
import threading

LANGUAGES = ("ru", "en")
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
