"""
LaVague tarayıcı ajanı — ortam değişkenleriyle çalışır; etkileşimli parametre yok.

Zorunlu:
  OPENAI_API_KEY

Tek adım modu (pipeline yoksa):
  BROWSER_AI_START_URL, BROWSER_AI_OBJECTIVE, BROWSER_AI_HEADLESS

İsteğe bağlı (ortak):
  BROWSER_AI_CLEAN_SCREENSHOTS  Başta screenshots silinsin mi (1 varsayılan; 0 Windows kilit uyarılarını azaltabilir)

Hız (BROWSER_AI_FAST=1 önerilir — daha ucuz/hızlı multimodal model + kısa beklemeler):
  BROWSER_AI_LLM_MODEL, BROWSER_AI_MM_LLM_MODEL, BROWSER_AI_EMBEDDING_MODEL — FAST=1 iken varsayılan gpt-4o-mini
  BROWSER_AI_DOM_IDLE_TIMEOUT  Selenium bekleme (sn), varsayılan FAST’te 6 / değilse 10
  BROWSER_AI_TIME_BETWEEN_ACTIONS  Lavague eylem arası gecikme (sn), FAST’te varsayılan 0.35
  BROWSER_AI_NAV_N_ATTEMPTS  Nav motor deneme sayısı, FAST’te varsayılan 3
  BROWSER_AI_AGENT_N_STEPS  WebAgent üst adım sınırı, FAST’te varsayılan 8
  BROWSER_AI_PAGE_LOAD_STRATEGY  eager | normal | none (varsayılan eager)
  BROWSER_AI_VIEWPORT_WIDTH / HEIGHT  Küçük viewport ekran görüntüsünü hafifletir
  BROWSER_AI_VERBOSE_LAVAGUE=1  Lavague INFO loglarını açar

Pipeline modu (öncelik sırası):
  1) BROWSER_AI_PIPELINE_JSON — adımların tam JSON dizisi (pentest orkestrasyonu için uygun)
  2) BROWSER_AI_PIPELINE_FILE — JSON dosya yolu (göreli yol proje köküne göre çözülür)
  3) Proje kökünde pipeline.json varsa otomatik kullanılır
  Yoksa tek adım moduna düşülür.

Pipeline adımları — her öğe:
  {"action": "goto", "url": "https://...", "optional": true}  — optional: url boşsa adım atlanır
  {"action": "run", "objective": "...", "max_steps": 8, "strict": false, "continue_on_error": true}
       — continue_on_error: LLM/LaVague hatasında pipeline durmaz (pentest akışı için)
  {"action": "sleep", "seconds": 2}  — LLM yok, sadece bekleme
  {"action": "assert_url", "contains": "/admin", "optional": true}
       — LLM yok; mevcut adres çubuğu URL’sinde metin arar (hassas sayfalar için önerilir)

BROWSER_AI_STRICT_OBJECTIVES=1 (varsayılan): run metnine kısa "az gezin, sadece görev" kısıtı eklenir.
BROWSER_AI_PIPELINE_RUN_MAX_STEPS: run adımlarında max_steps verilmezse kullanılan üst sınır (varsayılan 8).

Metin içinde ${ORTAM_DEGISKENI} yer tutucuları çalışma anında os.environ ile değiştirilir
(ör. ${BROWSER_AI_LOGIN_USERNAME}). Şifre ve kullanıcı adını .env / ortama koyun, JSON'a yazmayın.

Telemetri: LAVAGUE_TELEMETRY yoksa NONE atanır.

LaVague uyumluluğu: Bazı model çıktıları ``**Next Engine:**`` biçiminde olur; kütüphane yalnızca
``Next engine:`` beklediği için çalıştırma öncesi metin normalize edilir (çökme önlenir).

Vercel (kendi projen): "Protection Bypass for Automation" sırrını kullan.
  VERCEL_AUTOMATION_BYPASS_SECRET veya BROWSER_AI_VERCEL_BYPASS_SECRET — Dashboard'tan üretilir.
  İsteğe bağlı: BROWSER_AI_VERCEL_SET_BYPASS_COOKIE=1 (varsayılan 1) — sonraki sayfa geçişlerinde çerez taşınır.
  Ayrıntı: https://vercel.com/docs/deployment-protection/methods-to-bypass-deployment-protection/protection-bypass-automation
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8")
        except Exception:
            pass

_ROOT = Path(__file__).resolve().parent
_ENV_REF = re.compile(r"\$\{([^}]+)\}")


def _load_env_files() -> None:
    """Proje kökündeki .env dosyasını os.environ'a yükler."""
    try:
        from dotenv import load_dotenv
    except ImportError:
        return

    load_dotenv(_ROOT / ".env")


def _truthy(value: str | None, *, default: bool) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


_REFUSAL_PATTERNS = re.compile(
    r"(?i)(i('m|\s+am)\s+sorry|can'?t\s+assist|cannot\s+assist|"
    r"i\s+can'?t\s+help|unable\s+to\s+(help|assist)|"
    r"i\s+apologize|as\s+an\s+ai\s+i\s+(cannot|can'?t)|"
    r"this\s+request\s+(violates|goes\s+against)|"
    r"against\s+my\s+(guidelines|policy|policies))"
)


def _patch_lavague_next_engine_parser() -> None:
    """
    İki şeyi düzeltir:
    1. LLM '**Next Engine:**' yazarsa normalize eder.
    2. Model reddi cevabı ('I'm sorry...') gelince ValueError yerine COMPLETE döner;
       böylece o adım tamamlanmış sayılır ve pipeline devam edebilir.
    """
    import lavague.core.utilities.format_utils as fmt

    _orig = fmt.extract_next_engine
    _marker = re.compile(
        r"(?s)(?:\*{1,3}\s*|#{1,6}\s*)?Next\s+[Ee]ngine(?:\s*\*{1,3})?\s*:",
    )

    def _wrapped(text: str, next_engines: list[str] | None = None):
        if next_engines is None:
            next_engines = fmt.DEFAULT_ENGINES
        # Model reddi: COMPLETE döndür, ValueError atma
        stripped = text.strip()
        if _REFUSAL_PATTERNS.search(stripped) and "Next engine" not in stripped:
            import logging
            logging.getLogger("lavague").warning(
                "Model reddi alındı, adım COMPLETE olarak işaretlendi: %s",
                stripped[:120],
            )
            return "COMPLETE"
        normalized = _marker.sub("Next engine:", text)
        return _orig(normalized, next_engines)

    fmt.extract_next_engine = _wrapped


def _substitute_env(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        return os.environ.get(match.group(1), "")

    return _ENV_REF.sub(repl, text)


def _vercel_automation_bypass_secret() -> str:
    return (
        os.environ.get("VERCEL_AUTOMATION_BYPASS_SECRET")
        or os.environ.get("BROWSER_AI_VERCEL_BYPASS_SECRET")
        or ""
    ).strip()


def _apply_vercel_automation_bypass(url: str) -> str:
    """
    Vercel resmi otomasyon bypass'ı: sorgu parametreleri (Selenium her istekte header taşımaz).
    """
    secret = _vercel_automation_bypass_secret()
    if not secret:
        return url
    try:
        parts = urlparse(url)
    except ValueError:
        return url
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q["x-vercel-protection-bypass"] = secret
    if _truthy(os.environ.get("BROWSER_AI_VERCEL_SET_BYPASS_COOKIE"), default=True):
        q["x-vercel-set-bypass-cookie"] = "true"
    new_query = urlencode(q)
    return urlunparse(
        (parts.scheme, parts.netloc, parts.path, parts.params, new_query, parts.fragment),
    )


def _parse_pipeline_json(raw: str, source: str) -> list[dict[str, object]]:
    raw = raw.strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        print(f"Hata: {source} geçerli JSON değil: {e}", file=sys.stderr)
        raise SystemExit(1) from e
    if not isinstance(data, list):
        print(f"Hata: {source} bir JSON dizi (array) olmalı.", file=sys.stderr)
        raise SystemExit(1)
    return data  # type: ignore[return-value]


def _resolve_pipeline_path(explicit: str) -> Path:
    p = Path(explicit)
    if not p.is_absolute():
        p = _ROOT / p
    return p


def _load_pipeline_steps() -> list[dict[str, object]] | None:
    """
    Pipeline adımlarını döndürür; None = pipeline kullanılmayacak (tek adım modu).
    """
    inline = (os.environ.get("BROWSER_AI_PIPELINE_JSON") or "").strip()
    if inline:
        return _parse_pipeline_json(inline, "BROWSER_AI_PIPELINE_JSON")

    file_env = (os.environ.get("BROWSER_AI_PIPELINE_FILE") or "").strip()
    if file_env:
        path = _resolve_pipeline_path(file_env)
        if not path.is_file():
            print(f"Hata: BROWSER_AI_PIPELINE_FILE yok veya dosya değil: {path}", file=sys.stderr)
            raise SystemExit(1)
        return _parse_pipeline_json(path.read_text(encoding="utf-8"), str(path))

    default = _ROOT / "pipeline.json"
    if default.is_file():
        return _parse_pipeline_json(default.read_text(encoding="utf-8"), str(default))

    return None


def _fast_profile() -> bool:
    return _truthy(os.environ.get("BROWSER_AI_FAST"), default=False)


def _float_env(key: str, default: float) -> float:
    try:
        return float((os.environ.get(key) or str(default)).strip())
    except ValueError:
        return default


def _int_env(key: str, default: int, lo: int, hi: int) -> int:
    try:
        v = int((os.environ.get(key) or str(default)).strip())
        return max(lo, min(v, hi))
    except ValueError:
        return default


def _lavague_quiet_logs() -> None:
    import logging

    if _truthy(os.environ.get("BROWSER_AI_VERBOSE_LAVAGUE"), default=False):
        return
    for name in ("lavague", "lavague.core", "lavague.core.agents", "lavague.drivers"):
        logging.getLogger(name).setLevel(logging.WARNING)


def _chrome_options(headless: bool):
    from selenium.webdriver.chrome.options import Options

    co = Options()
    if headless:
        co.add_argument("--headless=new")
    co.add_argument("--no-sandbox")
    co.add_argument("--disable-web-security")
    co.add_argument("--disable-site-isolation-trials")
    co.add_argument("--disable-notifications")
    co.add_argument("--disable-dev-shm-usage")
    strategy = (os.environ.get("BROWSER_AI_PAGE_LOAD_STRATEGY") or "eager").strip().lower()
    if strategy in ("eager", "none", "normal"):
        co.page_load_strategy = strategy
    ua = (os.environ.get("BROWSER_AI_CHROME_USER_AGENT") or "").strip()
    if ua:
        co.add_argument(f"user-agent={ua}")
    else:
        co.add_argument(
            "user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        )
    return co


def _openai_context():
    from lavague.contexts.openai import OpenaiContext

    fast = _fast_profile()
    llm_default = "gpt-4o-mini" if fast else "gpt-4o"
    llm = (os.environ.get("BROWSER_AI_LLM_MODEL") or "").strip() or llm_default
    mm = (os.environ.get("BROWSER_AI_MM_LLM_MODEL") or "").strip() or llm
    emb = (os.environ.get("BROWSER_AI_EMBEDDING_MODEL") or "").strip() or "text-embedding-3-small"
    return OpenaiContext(llm=llm, mm_llm=mm, embedding=emb)


def _inject_credentials(driver_obj: object, step: dict[str, object]) -> None:
    """
    LLM kullanmadan Selenium ile doğrudan form doldurma.

    Adım şeması:
      {
        "action": "inject",
        "username_selector": "input[name='email']",   // CSS selector (varsayılan: bilinen input[type=email/text])
        "password_selector": "input[type='password']",
        "submit_selector":   "button[type='submit']",  // opsiyonel; boşsa Enter gönderilir
        "username": "${BROWSER_AI_LOGIN_USERNAME}",    // yer tutucu zaten çözülmüş gelir
        "password": "${BROWSER_AI_LOGIN_PASSWORD}",
        "clear_first": true,                           // alanı silip yaz (varsayılan true)
        "wait_after": 2                                // submit sonrası bekleme sn (varsayılan 2)
      }
    """
    from selenium.webdriver.common.by import By
    from selenium.webdriver.common.keys import Keys
    from selenium.webdriver.support.ui import WebDriverWait
    from selenium.webdriver.support import expected_conditions as EC

    # Selenium WebDriver nesnesini al
    selenium_driver = getattr(driver_obj, "driver", None)
    if selenium_driver is None:
        raise RuntimeError("inject: Selenium driver bulunamadı.")

    username = _substitute_env(str(step.get("username") or "").strip())
    password = _substitute_env(str(step.get("password") or "").strip())
    if not username or not password:
        raise ValueError("inject: 'username' ve 'password' boş olamaz.")

    u_sel = _substitute_env(str(step.get("username_selector") or "").strip())
    p_sel = _substitute_env(str(step.get("password_selector") or "").strip())
    s_sel = _substitute_env(str(step.get("submit_selector") or "").strip())
    clear_first = _truthy(str(step.get("clear_first", "true")), default=True)
    wait_after = max(0.0, min(float(step.get("wait_after", 2)), 30.0))
    timeout = 10

    # Selector yoksa yaygın kalıpları dene
    _USERNAME_FALLBACKS = [
        "input[type='email']",
        "input[name='email']",
        "input[name='username']",
        "input[name='user']",
        "input[type='text']",
        "input[autocomplete='email']",
        "input[autocomplete='username']",
    ]
    _PASSWORD_FALLBACKS = [
        "input[type='password']",
        "input[name='password']",
        "input[name='pass']",
        "input[autocomplete='current-password']",
    ]
    _SUBMIT_FALLBACKS = [
        "button[type='submit']",
        "input[type='submit']",
        "button:not([type])",
    ]

    def _find(selectors: list[str], provided: str, label: str):
        candidates = [provided] + selectors if provided else selectors
        for sel in candidates:
            try:
                el = WebDriverWait(selenium_driver, timeout).until(
                    EC.element_to_be_clickable((By.CSS_SELECTOR, sel))
                )
                return el
            except Exception:
                continue
        raise RuntimeError(f"inject: '{label}' alanı bulunamadı. Denenen: {candidates}")

    u_el = _find(_USERNAME_FALLBACKS, u_sel, "username")
    if clear_first:
        u_el.clear()
    u_el.send_keys(username)

    p_el = _find(_PASSWORD_FALLBACKS, p_sel, "password")
    if clear_first:
        p_el.clear()
    p_el.send_keys(password)

    if s_sel or any(True for s in _SUBMIT_FALLBACKS):
        try:
            btn = _find(_SUBMIT_FALLBACKS, s_sel, "submit")
            btn.click()
        except Exception:
            p_el.send_keys(Keys.RETURN)
    else:
        p_el.send_keys(Keys.RETURN)

    if wait_after > 0:
        time.sleep(wait_after)


def _pipeline_default_max_steps() -> int:
    raw = (os.environ.get("BROWSER_AI_PIPELINE_RUN_MAX_STEPS") or "8").strip()
    try:
        n = int(raw)
    except ValueError:
        return 8
    return max(1, min(n, 50))


def _wrap_run_objective(objective: str, step: dict[str, object]) -> str:
    if step.get("strict") is False:
        return objective
    if not _truthy(os.environ.get("BROWSER_AI_STRICT_OBJECTIVES"), default=True):
        return objective
    return (
        "Constraints: Use as few actions as possible. Do not open unrelated menus or "
        "browse sections not needed for the task. Only interact with controls required "
        "on the current screen. If the task is already done, complete immediately.\n\n"
        f"Task: {objective}"
    )


def _run_pipeline(agent: object, steps: list[dict[str, object]]) -> None:
    saved_n_steps = getattr(agent, "n_steps", 10)
    default_max = _pipeline_default_max_steps()
    try:
        for i, step in enumerate(steps):
            if not isinstance(step, dict):
                print(f"Hata: pipeline[{i}] nesne (object) olmalı.", file=sys.stderr)
                raise SystemExit(1)
            action = (step.get("action") or "").strip()
            if action == "goto":
                url = _substitute_env(str(step.get("url") or "").strip())
                if not url:
                    if _truthy(str(step.get("optional")), default=False):
                        print(f"Uyarı: pipeline[{i}] goto atlandı (boş url, optional).", file=sys.stderr)
                        continue
                    print(f"Hata: pipeline[{i}] goto için 'url' gerekli.", file=sys.stderr)
                    raise SystemExit(1)
                agent.get(_apply_vercel_automation_bypass(url))
            elif action == "run":
                objective = _substitute_env(str(step.get("objective") or "").strip())
                if not objective:
                    print(f"Hata: pipeline[{i}] run için 'objective' gerekli.", file=sys.stderr)
                    raise SystemExit(1)
                wrapped = _wrap_run_objective(objective, step)
                ms = step.get("max_steps")
                if ms is not None:
                    try:
                        agent.n_steps = max(1, min(int(ms), 50))
                    except (TypeError, ValueError):
                        agent.n_steps = default_max
                else:
                    agent.n_steps = default_max
                cont = _truthy(str(step.get("continue_on_error")), default=False) or _truthy(
                    os.environ.get("BROWSER_AI_RUN_CONTINUE_ON_ERROR"),
                    default=False,
                )
                try:
                    agent.run(wrapped)
                except Exception as e:
                    if cont:
                        print(f"Uyarı: pipeline[{i}] run atlandı (continue_on_error): {e}", file=sys.stderr)
                    else:
                        raise
                agent.n_steps = saved_n_steps
            elif action == "inject":
                drv = getattr(agent, "driver", None)
                if drv is None:
                    print(f"Hata: pipeline[{i}] inject: agent.driver yok.", file=sys.stderr)
                    raise SystemExit(1)
                cont = _truthy(str(step.get("continue_on_error")), default=False) or _truthy(
                    os.environ.get("BROWSER_AI_RUN_CONTINUE_ON_ERROR"), default=False
                )
                try:
                    _inject_credentials(drv, step)
                except Exception as e:
                    if cont:
                        print(f"Uyarı: pipeline[{i}] inject atlandı (continue_on_error): {e}", file=sys.stderr)
                    else:
                        raise
            elif action == "sleep":
                try:
                    sec = float(step.get("seconds", 1))
                except (TypeError, ValueError):
                    sec = 1.0
                sec = max(0.0, min(sec, 120.0))
                time.sleep(sec)
            elif action == "assert_url":
                needle = _substitute_env(
                    str(step.get("contains") or step.get("path_contains") or "").strip(),
                )
                if not needle:
                    print(f"Hata: pipeline[{i}] assert_url için 'contains' gerekli.", file=sys.stderr)
                    raise SystemExit(1)
                drv = getattr(agent, "driver", None)
                cur = (drv.get_url() or "") if drv is not None else ""
                if needle in cur:
                    print(f"[{i}] assert_url OK — {cur}", flush=True)
                else:
                    msg = f"pipeline[{i}] assert_url: '{needle}' URL içinde yok: {cur!r}"
                    if _truthy(str(step.get("optional")), default=False):
                        print(f"Uyarı: {msg}", file=sys.stderr)
                    else:
                        print(f"Hata: {msg}", file=sys.stderr)
                        raise SystemExit(1)
            elif action == "print_url":
                drv = getattr(agent, "driver", None)
                cur = (drv.get_url() or "?") if drv is not None else "?"
                label = step.get("label") or f"step[{i}]"
                print(f"[URL] {label}: {cur}", flush=True)
            elif action == "screenshot":
                drv = getattr(agent, "driver", None)
                if drv is not None:
                    import hashlib
                    sel_drv = getattr(drv, "driver", drv)
                    ts = str(int(time.time()))
                    label = re.sub(r"[^\w\-]", "_", str(step.get("label") or f"step{i}"))
                    fname = f"debug_{label}_{ts}.png"
                    dest = _ROOT / fname
                    try:
                        sel_drv.save_screenshot(str(dest))
                        print(f"[screenshot] {dest}", flush=True)
                    except Exception as e:
                        print(f"Uyarı: screenshot alınamadı: {e}", file=sys.stderr)
            else:
                print(
                    f"Hata: pipeline[{i}] bilinmeyen action={action!r}. "
                    "Kullanın: goto | run | inject | sleep | assert_url | print_url | screenshot.",
                    file=sys.stderr,
                )
                raise SystemExit(1)
    finally:
        agent.n_steps = saved_n_steps


def main() -> int:
    _load_env_files()

    if "LAVAGUE_TELEMETRY" not in os.environ:
        os.environ["LAVAGUE_TELEMETRY"] = "NONE"

    api_key = (os.environ.get("OPENAI_API_KEY") or "").strip()
    if not api_key:
        print(
            "Hata: OPENAI_API_KEY ortamda yok. Sistem ortamına veya .env dosyasına ekleyin.",
            file=sys.stderr,
        )
        return 1
    os.environ["OPENAI_API_KEY"] = api_key

    start_url = (os.environ.get("BROWSER_AI_START_URL") or "").strip()
    if not start_url:
        start_url = "https://huggingface.co/docs"

    objective = (os.environ.get("BROWSER_AI_OBJECTIVE") or "").strip()
    if not objective:
        objective = "Go on the quicktour of PEFT"

    headless = _truthy(os.environ.get("BROWSER_AI_HEADLESS"), default=True)
    clean_screens = _truthy(os.environ.get("BROWSER_AI_CLEAN_SCREENSHOTS"), default=True)

    os.chdir(_ROOT)
    _patch_lavague_next_engine_parser()

    from lavague.core import ActionEngine, WorldModel
    from lavague.core.agents import WebAgent
    from lavague.drivers.selenium import SeleniumDriver

    fast = _fast_profile()
    dom_timeout = _int_env("BROWSER_AI_DOM_IDLE_TIMEOUT", 6 if fast else 10, 2, 60)
    tba = _float_env("BROWSER_AI_TIME_BETWEEN_ACTIONS", 0.35 if fast else 1.5)
    n_att = _int_env("BROWSER_AI_NAV_N_ATTEMPTS", 3 if fast else 5, 1, 10)
    agent_n = _int_env("BROWSER_AI_AGENT_N_STEPS", 8 if fast else 10, 1, 50)
    vw = _int_env("BROWSER_AI_VIEWPORT_WIDTH", 960 if fast else 1080, 400, 1920)
    vh = _int_env("BROWSER_AI_VIEWPORT_HEIGHT", 720 if fast else 1080, 400, 2160)

    ctx = _openai_context()
    driver = SeleniumDriver(
        headless=headless,
        width=vw,
        height=vh,
        options=_chrome_options(headless),
        waiting_completion_timeout=dom_timeout,
    )
    action_engine = ActionEngine.from_context(
        ctx,
        driver,
        time_between_actions=tba,
        n_attempts=n_att,
    )
    world_model = WorldModel.from_context(ctx)
    _lavague_quiet_logs()
    agent = WebAgent(
        world_model,
        action_engine,
        clean_screenshot_folder=clean_screens,
        n_steps=agent_n,
    )

    steps = _load_pipeline_steps()
    if steps is not None:
        if len(steps) == 0:
            print("Hata: pipeline boş dizi.", file=sys.stderr)
            return 1
        _run_pipeline(agent, steps)
    else:
        agent.get(_apply_vercel_automation_bypass(start_url))
        agent.run(objective)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
