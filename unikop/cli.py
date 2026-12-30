"""unikop — command line for unikop on a UniFi gateway."""
import argparse
import hashlib
import json
import os
import sys
import time

from . import __version__, core, system
from .core import UnikopError
from .i18n import set_language, tr


def warn_all(warnings):
    for w in warnings:
        print(tr("предупреждение: ") + w)


def cmd_init(args):
    core.init()
    print(tr("готово. Отредактируйте %s и выполните `unikop apply`.") % core.P.config)


@core.download_time(300)  # 0.8.5: nobody cuts a wait over SSH: a big list over a slow line gets its time here
def cmd_apply(args):
    res = core.apply(force_subs=args.refresh, dry_run=args.dry_run)
    warn_all(res["warnings"])
    if res["applied"]:
        print(tr("применено: %d точек входа, %d секций") % (res["entries"], res["sections"]))
    else:
        print(tr("конфиг проверен: %s (не применён)") % res["staged"])


def cmd_check(args):
    sb, warnings, _ = core.build(core.load_config(), False)
    warn_all(warnings)
    if args.print:
        print(json.dumps(sb, ensure_ascii=False, indent=2))
    else:
        print(tr("конфиг корректен: %d выходов, %d правил") % (len(sb["outbounds"]), len(sb["route"]["rules"])))


def cmd_wg_conf(args):
    entry, text = core.client_conf(args.entry)
    if args.output:
        core.write_atomic(args.output, text)
        print(tr("сохранено в %s") % args.output)
    else:
        sys.stdout.write(text)
    print(tr("\n# UniFi: Settings → VPN → VPN Client → Create New → WireGuard → загрузите этот файл,\n"
          "# затем Policy Engine → Policy Table: направьте нужные устройства/VLAN в этот VPN Client."),
          file=sys.stderr)


def cmd_status(args):
    st = core.status()
    print(tr("сервис:   %s") % st["service"])
    cur = core.current_core()
    print(tr("ядро:     %s") % (core.CORES[cur]["title"] if cur else tr("не выбрано")))
    for e in st["entries"]:
        print(tr("вход:     %-10s udp 127.0.0.1:%d") % (e["id"], e["port"]))
    print(tr("панель:   %s") % (tr("включена — https://<IP шлюза>") + system.PANEL_PATH
                            if system.nginx_present() else tr("выключена (unikop web enable)")))
    if st["service"] != "active":
        return
    from . import bypass
    warn_all(bypass.text(i) for i in st["bypass"])
    try:
        rt = core.runtime()
    except UnikopError as exc:
        print(exc)
        return
    for g in rt["groups"]:
        d = next((m["delay"] for m in g["members"] if m["tag"] == g["now"]), None)
        print(tr("группа:   %-16s → %s%s") % (g["tag"], g["now"], tr(" (%d мс)") % d if d else ""))
    print(tr("соединений: %d") % rt["total"]["count"])


def cmd_guard(args):
    if args.remove:
        return core.unguard()
    core.guard()
    # 0.8.5: once more here (ExecStartPre), with nothing running: an apply that switches cores comes to the guard
    # while the old one still sends, and its packets put the entry back
    from . import sidecar
    sidecar.drop_stale_flows(core.entry_ports(), core.ns_core())
    # Before the core starts (ExecStartPre): device IPs kept from the first connection, or sections
    # with device conditions would see the VPN Client's address and fall to direct until the timer.
    from . import srcip
    try:
        srcip.before_start()
    except Exception as exc:  # the core starts as it did before
        print(tr("предупреждение: порт VPN Client не обновлён: %s") % exc)
    try:
        if core.load_config()["settings"].get("preserve_source_ip"):
            srcip.apply(True)
    except Exception as exc:  # the guard itself is done; a start must not fail over this
        print(tr("предупреждение: IP устройств не сохраняются: %s") % exc)


def cmd_dns_redirect(args):
    """systemd hooks of the core: ExecStartPost turns the redirect on once sing-box listens,
    ExecStopPost takes it off, so a stopped core never leaves the LAN without DNS. Never fails the unit."""
    try:
        on = core.dns_redirect(wait=args.wait, assume_up=args.up) if not args.off else core.dns_redirect(off=True)
        print(tr("DNS устройств: через sing-box") if on else tr("DNS устройств: UniFi"))
    except Exception as exc:
        print(tr("предупреждение: перенаправление DNS: %s") % exc)


def cmd_srcip(args):
    from . import srcip
    cfg = core.load_config()
    on = bool(cfg["settings"].get("preserve_source_ip"))
    if args.action in ("enable", "disable"):
        cfg["settings"]["preserve_source_ip"] = args.action == "enable"
        core.save_config(cfg)
        note = srcip.apply(args.action == "enable")
        print(note or (tr("включено") if args.action == "enable" else tr("выключено")))
        return
    ifaces = srcip.entry_interfaces()
    print(tr("настройка «Сохранять IP устройств»: %s") % (tr("включена") if on else tr("выключена")))
    if not ifaces:
        print(tr("UniFi VPN Client, подключённый к точке входа, не найден (wg show all endpoints)."))
        print(tr("Загрузите .conf точки входа в UniFi: Settings → VPN → VPN Client."))
        return
    for i, port in sorted(ifaces.items()):
        print("  %s → 127.0.0.1:%d" % (i, port))
    rules = srcip._rules()
    print(tr("исключение из NAT: %s") % (tr("есть") if rules else tr("нет")))
    if args.action == "status":
        return
    srcip.hold(args.wait)
    srcip.apply(True, ifaces)
    print(tr("Исключение включено на %d с. Откройте пару сайтов на устройстве, которое идёт через VPN Client"
          " (новые соединения — старые остаются с прежним NAT)…") % args.wait)
    seen = srcip.collections.Counter()
    try:
        deadline = time.time() + args.wait
        while time.time() < deadline:
            try:
                for k, v in srcip.observed_sources(core.clash("/connections").get("connections")).items():
                    seen[k] = max(seen[k], v)
            except core.UnikopError as exc:
                print("Clash API: %s" % exc)
                break
            time.sleep(2)
    finally:
        if not on:
            srcip.apply(False)
        srcip.release()
    verdict = srcip.verdict(seen)
    for src, n in seen.most_common(10):
        print(tr("  источник %-16s соединений: %d") % (src, n))
    if verdict == "preserved":
        print(tr("ИТОГ: sing-box видит адреса устройств.") if on else
              tr("ИТОГ: sing-box видит адреса устройств. Включите: unikop srcip enable"))
    elif verdict == "masqueraded":
        print(tr("ИТОГ: все соединения приходят с адреса туннеля — UniFi подменяет адрес иначе."
              " Пришлите вывод: iptables -t nat -S POSTROUTING; iptables -t nat -S | grep -i wgclt"))
    else:
        print(tr("ИТОГ: соединений через точку входа не было. Проверьте Policy Engine и повторите."))


def _maint_step(fn):
    """One maintenance step; its failure is reported and does not cancel the others."""
    try:
        note = fn()
    except (UnikopError, OSError) as exc:
        print(tr("предупреждение: ") + str(exc))
        return
    except Exception as exc:  # 0.7.1: a bug in one step stopped schedules, alerts and updates of lists after it
        print(tr("предупреждение: ") + "%s: %s" % (type(exc).__name__, exc))
        return
    if note:
        print(note)


def _notify_tick():
    """Alerts never stop the timer's other work: whatever goes wrong in them is a warning."""
    from . import notify
    try:
        notify.tick()
    except UnikopError:
        raise
    except Exception as exc:
        raise UnikopError(tr("уведомления: %s") % type(exc).__name__)


@core.download_time(core.TIMER_DOWNLOADS)  # 0.8.5: or the checks below would wait for a server that is not there
def cmd_maint(args):
    from . import sidecar, srcip, uipatch
    _maint_step(lambda: core.guard() and None)
    _maint_step(lambda: system.maint_web() and tr("маршрут панели в nginx восстановлен"))
    for step in (uipatch.maint, sidecar.maint, srcip.maint):
        _maint_step(step)
    _maint_step(lambda: core.dns_redirect() and None)
    from . import update
    _maint_step(update.maint)  # once a day: is there a newer release (the panel shows it)
    from . import applycheck, fixes
    _maint_step(applycheck.maint)  # an apply that took the internet away goes back, if the panel did not
    _maint_step(fixes.maint)  # «Всё напрямую» ends on time
    if core.service_state() == "active":
        _maint_step(lambda: core.health_tick() and None)
        _maint_step(core.dns_health_tick)
        from . import bypass
        _maint_step(bypass.ensure)  # 0.8.0: which sections go past the VPN, if an older version applied this
        _maint_step(lambda: srcip.tick(time.time()))
    _maint_step(core.schedule_tick)  # 0.5.0: a section's schedule opened or closed its window
    _maint_step(_notify_tick)  # 0.4.8: Telegram, on a change of what the steps above found
    if os.path.exists(core.stopped_path()):
        if core.service_state() == "active":
            os.remove(core.stopped_path())  # started again (a reboot, systemctl start): a later crash is a crash
        elif os.path.exists(core.P.run):
            return  # stopped from the panel: a rebuild would start it again
    # Rebuild from what is running, not from config.json: that may hold saved changes that failed
    # to start, and retrying them every 30 s would restart the cores again and again. The downloads
    # below take a while; whatever is applied (or stopped) from the panel meanwhile wins: apply()
    # compares this revision under the lock.
    revision = core.applied_revision()
    cfg = core.applied_config()
    if cfg is None:
        try:
            cfg = core.load_config()
        except UnikopError:
            return
        # Not applied by this version yet: config.json is fine only if nothing is pending in it.
        if not os.path.exists(core.P.run_config) or \
                os.path.getmtime(core.P.config) > os.path.getmtime(core.P.run_config):
            return
    from .generator import wanted_rule_sets
    if not core.section_subscriptions(cfg) and not wanted_rule_sets(cfg):
        return
    # Downloads run outside the lock (every file is replaced atomically): a slow provider must not
    # hold up a Save & apply from the panel.
    sub_notes = []
    # 0.7.1: what matters is whether the core runs these lists, not whether this very tick downloaded them:
    # the rebuild may have failed since, or «Обновить серверы» and `unikop check` may have made the download.
    ran_subs = core.subs_applied()
    if ran_subs is None:
        # applied by an older version: the lists as they were before this tick, if they are what runs: one that
        # version downloaded and failed to apply is still to be brought to the core
        ran_subs = core.subs_state(cfg) if core.runs_cached_lists(cfg) else {}
        core.note_subs_applied(ran_subs)
    _, warnings, _ = core.refresh_subscriptions(cfg, False, notes=sub_notes)
    subs = core.subs_state(cfg)
    subs_changed = any(v is not None and v != ran_subs.get(k) for k, v in subs.items())
    files, rs_warnings, _ = core.refresh_rule_sets(cfg, False)
    warn_all(warnings + rs_warnings)
    # A new subscription list, or a rule-set that just became available or changed its file (JSON ↔
    # SRS: another path and format), needs a rebuild. Changed contents of the same file do not:
    # sing-box reloads local rule-set files itself.
    if not (subs_changed or core.rule_sets_moved(files)):
        return
    # Once a rebuild with these lists failed, wait instead of retrying each tick: each try may restart the
    # core. 0.7.1: not for ever, the reason may have passed: 10 minutes, then twice as long up to 6 hours.
    attempt = hashlib.sha256(json.dumps([cfg, sorted(files), subs_changed and subs],
                                        sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    failed = os.path.join(core.P.run, "maint-failed")
    now, tries = time.time(), 0
    try:
        last = core.read_json(failed, {})
    except (UnikopError, OSError):  # written by an older version
        last = {}
    if isinstance(last, dict) and last.get("key") == attempt:
        tries = int(last.get("n") or 1)
        if now - float(last.get("at") or 0) < min(core.SCHEDULE_RETRY * 2 ** (tries - 1), 6 * 3600):
            return
    print(tr("подписки или списки изменились — пересобираю конфиг") + (" (%s)" % "; ".join(sub_notes) if sub_notes else ""))
    try:
        warn_all(core.apply(cfg=cfg, if_revision=revision)["warnings"])
    except core.Superseded as exc:
        print(str(exc))
        return
    except (UnikopError, OSError) as exc:
        try:
            core.write_atomic(failed, json.dumps({"key": attempt, "at": now, "n": tries + 1}))
        except OSError:
            pass  # a full disk: an apply stops at its first write then, before the core is touched
        if isinstance(exc, OSError):
            raise UnikopError(core.os_reason(exc))
        raise
    if os.path.exists(failed):
        os.unlink(failed)


def cmd_boot(args):
    """After a firmware update wiped /etc: units back, then the same path as `unikop apply` — current
    generator, the AmneziaWG/xhttp sidecar with its unit, a checked restart that rolls back."""
    from . import sidecar

    def start_previous():
        core.run("systemctl", "restart", core.SERVICE + ".service", check=False)
        if os.path.exists(sidecar.config_path()) and not core.ns_core():
            sidecar.install_unit()
            core.run("systemctl", "enable", "--now", sidecar.SERVICE, check=False)
    system.install_units()
    _maint_step(lambda: core.guard() and None)
    if os.path.exists(core.P.run_config):
        # 0.7.1: the config on disk runs first. apply() downloads every list and subscription that is due
        # before it starts the core: minutes without the VPN where GitHub is blocked, and systemd kills
        # the restore after five.
        try:
            start_previous()
        except UnikopError as exc:
            warn_all([str(exc)])
        try:
            # 0.8.5: what ran before, as the timer does: config.json may hold edits nobody has applied
            warn_all(core.apply(log=print, cfg=core.applied_config())["warnings"])
        except Exception as exc:  # whatever went wrong, the previous config must come up
            print(tr("предупреждение: пересборка не удалась (%s) — запускаю прежний конфиг") % exc)
            start_previous()
    # enable too: a firmware update wiped the unit's wants-link with the rest of /etc. 0.5.6: with the
    # panel off as well — the service relays the core's DNS and the servers' masks (system.web_disable).
    core.run("systemctl", "enable", core.SERVICE + "-api.service", check=False)
    core.run("systemctl", "restart", core.SERVICE + "-api.service", check=False)
    if os.path.exists(system.web_marker()):
        system.maint_web()
    core.run("systemctl", "start", core.SERVICE + "-maint.timer", check=False)


def cmd_restore(args):
    """At every boot (unit unikop-boot.service, hook /data/on_boot.d/20-unikop.sh): nothing when the
    units are in place, `unikop boot` when a firmware update took them away. Both ways can run at
    once after an update; the lock lets the second one find the work done."""
    import fcntl
    os.makedirs(core.P.root, exist_ok=True)
    with open(os.path.join(core.P.root, ".restore.lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if system.units_in_place():
            print(tr("юниты на месте"))
            system.ensure_persist()
            return
        print(tr("юнитов нет (обновление прошивки?) — восстанавливаю"))
        cmd_boot(args)


def cmd_persist(args):
    from . import persist
    if args.action == "install":
        if not persist.supported():
            raise core.UnikopError(tr("на этом роутере нет кэша пакетов UniFi (%s, %s)") % (persist.CACHE_CONF, persist.PERSIST_DIR))
        persist.ensure()
    elif args.action == "remove":
        persist.remove()
    print(json.dumps(persist.status(), ensure_ascii=False, indent=2))


def cmd_install_units(args):
    system.install_units()


def cmd_language(args):
    if args.lang:
        from .uipatch import relabel
        core.save_language(args.lang)
        set_language(args.lang)
        error = relabel()
        if error:
            warn_all([error])
    print(core.configured_language())


def cmd_source(args):
    """0.4.8: the mirror and proxy for GitHub's files (install.sh --mirror/--proxy, Settings → «Обновления»)."""
    from . import mirror
    if args.mirror is not None or args.proxy is not None:
        mirror.save(args.mirror, args.proxy)
    cur = mirror.get()
    print(tr("зеркало: %s") % (cur["mirror"] or "—"))
    print(tr("прокси: %s") % (cur["proxy"] or "—"))


def cmd_web(args):
    if args.action == "enable":
        system.web_enable()
        print(tr("панель: https://<IP шлюза>%s (вход под администратором UniFi)") % system.PANEL_PATH)
    else:
        system.web_disable()
        print(tr("панель выключена"))


def cmd_core(args):
    if args.action == "list" or (not args.name and args.action != "ensure"):
        cur = core.current_core()
        for n, c in core.CORES.items():
            mark = "*" if n == cur else " "
            inst = tr("установлено") if os.access(core.core_path(n), os.X_OK) else tr("не скачано")
            print("%s %-9s %-40s %s" % (mark, n, c["title"], inst))
        return
    if args.action == "install":
        print(core.install_core(args.name))
        return
    if args.action == "ensure":
        core.ensure_core()
        return
    res = core.use_core(args.name, force=args.force)
    warn_all(res["warnings"])
    print(tr("ядро: %s") % core.CORES[args.name]["title"])


def cmd_ui(args):
    from . import uipatch
    if args.action == "enable":
        m = uipatch.enable()
        print(tr("встроено: Settings → VPN → «Unikop» (%s)") % ", ".join(v["name"] for v in m.values()))
        print(tr("Откройте один раз https://<IP шлюза>%srefresh — браузер сбросит кеш интерфейса UniFi.") % system.PANEL_PATH)
    elif args.action == "disable":
        uipatch.disable()
        print(tr("встраивание убрано; панель по-прежнему доступна по %s") % system.PANEL_PATH)
    else:
        print(json.dumps(uipatch.status(), ensure_ascii=False, indent=2))


def cmd_awg_netns(args):
    from . import sidecar
    sidecar.ns_up() if args.action == "up" else sidecar.ns_down()


def cmd_diag(args):
    from . import diag
    name, data = diag.build(include_logs=not args.no_logs)
    path = args.output or os.path.join("/tmp", name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    print(tr("диагностический архив: %s (%d КБ)") % (path, max(1, len(data) // 1024)))
    print(tr("Секреты из него убраны, сайтов, которые открывают устройства, в нём нет.") if args.no_logs else
          tr("Секреты из него убраны, сайты, которые открывают устройства, остаются — просмотрите logs.txt и runtime.json перед публикацией."))


def cmd_serve(args):
    from .api import serve
    serve(args.socket)


def main(argv=None):
    set_language(os.environ.get("UNIKOP_LANG") or core.configured_language())
    ap = argparse.ArgumentParser(prog="unikop", description=tr("Секции в стиле Forkop поверх UniFi VPN Client"))
    ap.add_argument("--version", action="version", version="unikop " + __version__)
    sp = ap.add_subparsers(dest="cmd")
    sp.required = True
    sp.add_parser("init", help=tr("создать каталоги, конфиг и ключи")).set_defaults(fn=cmd_init)
    p = sp.add_parser("apply", help=tr("собрать конфиг sing-box, проверить и перезапустить"))
    p.add_argument("--refresh", action="store_true", help=tr("принудительно обновить подписки"))
    p.add_argument("--dry-run", action="store_true", help=tr("только собрать и проверить"))
    p.set_defaults(fn=cmd_apply)
    p = sp.add_parser("check", help=tr("проверить config.json без sing-box"))
    p.add_argument("--print", action="store_true", help=tr("вывести итоговый конфиг sing-box"))
    p.set_defaults(fn=cmd_check)
    p = sp.add_parser("wg-conf", help=tr("WireGuard .conf для UniFi VPN Client"))
    p.add_argument("entry", nargs="?")
    p.add_argument("-o", "--output")
    p.set_defaults(fn=cmd_wg_conf)
    sp.add_parser("status", help=tr("состояние сервиса и групп")).set_defaults(fn=cmd_status)
    p = sp.add_parser("guard", help=tr("закрыть порты WireGuard от сети (iptables)"))
    p.add_argument("--remove", action="store_true")
    p.set_defaults(fn=cmd_guard)
    p = sp.add_parser("dns-redirect", help=tr("перенаправить DNS устройств в sing-box (режим DNS «через sing-box»)"))
    p.add_argument("--wait", type=float, default=0)
    p.add_argument("--up", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--off", action="store_true")
    p.set_defaults(fn=cmd_dns_redirect)
    p = sp.add_parser("srcip", help=tr("сохранение IP устройств для условий «Только для устройств»"))
    p.add_argument("action", choices=["status", "check", "enable", "disable"])
    p.add_argument("--wait", type=int, default=30)
    p.set_defaults(fn=cmd_srcip)
    p = sp.add_parser("web", help=tr("включить/выключить панель в интерфейсе UniFi"))
    p.add_argument("action", choices=["enable", "disable"])
    p.set_defaults(fn=cmd_web)
    p = sp.add_parser("core", help=tr("ядро: list | install NAME | use NAME (extended, sing-box, forkop) | ensure"))
    p.add_argument("action", choices=["list", "install", "use", "ensure"], nargs="?", default="list")
    p.add_argument("name", nargs="?", choices=list(core.CORES))
    p.add_argument("--force", action="store_true", help=tr("переключить даже на ядро, не работающее на UniFi (для тестов)"))
    p.set_defaults(fn=cmd_core)
    p = sp.add_parser("ui", help=tr("встроить панель в Settings → VPN интерфейса UniFi"))
    p.add_argument("action", choices=["enable", "disable", "status"])
    p.set_defaults(fn=cmd_ui)
    p = sp.add_parser("awg-netns", help=tr("(служба) пространство имён AmneziaWG: up | down"))
    p.add_argument("action", choices=["up", "down"])
    p.set_defaults(fn=cmd_awg_netns)
    p = sp.add_parser("serve", help=tr("(служба) API панели на unix-сокете"))
    p.add_argument("--socket", default=system.SOCKET)
    p.set_defaults(fn=cmd_serve)
    sp.add_parser("maint", help=tr("(таймер) guard, маршрут панели, подписки")).set_defaults(fn=cmd_maint)
    sp.add_parser("boot", help=tr("записать юниты заново и запустить службы (после обновления прошивки)")).set_defaults(fn=cmd_boot)
    sp.add_parser("restore", help=tr("(служба) после загрузки: вернуть юниты, если их стёрло обновление прошивки")).set_defaults(fn=cmd_restore)
    p = sp.add_parser("persist", help=tr("автозапуск после обновления прошивки: status | install | remove"))
    p.add_argument("action", nargs="?", default="status", choices=["status", "install", "remove"])
    p.set_defaults(fn=cmd_persist)
    sp.add_parser("install-units", help=tr("(установщик) записать systemd-юниты")).set_defaults(fn=cmd_install_units)
    p = sp.add_parser("diag", help=tr("диагностический архив для issue: версии, состояние, конфиги и журнал без секретов"))
    p.add_argument("-o", "--output", help=tr("куда записать (по умолчанию /tmp)"))
    p.add_argument("--no-logs", action="store_true", help=tr("без журнала служб"))
    p.set_defaults(fn=cmd_diag)
    p = sp.add_parser("source", help=tr("откуда скачивать файлы GitHub: зеркало и прокси (пусто — убрать)"))
    p.add_argument("--mirror", help=tr("префикс зеркала, например https://gh-proxy.com/"))
    p.add_argument("--proxy", help=tr("http://хост:порт"))
    p.set_defaults(fn=cmd_source)
    p = sp.add_parser("language", help=tr("язык панели и сообщений: ru или en"))
    p.add_argument("lang", nargs="?", choices=["ru", "en"])
    p.set_defaults(fn=cmd_language)
    args = ap.parse_args(argv)
    try:
        args.fn(args)
    except UnikopError as exc:
        print(tr("ошибка: ") + str(exc), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
