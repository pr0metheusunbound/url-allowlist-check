#!/usr/bin/env python3
"""Офлайн-проверка адреса по локальной политике или учебное сравнение на фиксированных данных."""
import argparse
import json
import re
import sys
from urllib.parse import urlsplit

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
PORTS = {"https": 443, "http": 80}
LIMIT = 8192
CODES = {"ALLOW": 0, "DENY": 1, "INVALID": 2, "DEMO": 0}
MESSAGES = {
    "match": "Имя и порт соответствуют локальным правилам.",
    "domain": "Имени хоста нет в списке разрешённых.",
    "port": "Политика допускает только стандартный порт для этой схемы.",
    "userinfo": "Политика запрещает учётные данные в адресе.",
    "bad_url": "Адрес недопустим или выходит за рамки поддерживаемого формата.",
    "bad_allow": "Нужны корректные доменные имена без схемы, пути и порта.",
    "arguments": "Проверьте параметры запуска. Справка доступна по --help.",
    "stdin": "Нужна одна строка с адресом в UTF-8.",
}


def dns_name(text):
    """Узкий профиль DNS. Не разрешаем IP-адреса, IDN и одночастные имена."""
    if not text or not text.isascii():
        raise ValueError
    name = text.lower().removesuffix(".")
    parts = name.split(".")
    if len(name) > 253 or len(parts) < 2 or not parts[-1].isalpha():
        raise ValueError
    if any(not LABEL.fullmatch(part) or part.startswith("xn--") for part in parts):
        raise ValueError
    return name


def check_url(url, allowed, allow_subdomains=False):
    """Вернуть только решение и код причины. В отчёте нет введённых данных."""
    try:
        domains = {dns_name(d.strip()) for d in allowed}
        if not domains:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        return "INVALID", "bad_allow"
    try:
        if (not isinstance(url, str) or not url or len(url) > LIMIT or
                not url.isascii() or not url.isprintable() or
                any(c in url for c in ' \\<>"`') or re.search(r"%(?![0-9A-Fa-f]{2})", url)):
            raise ValueError
        parts = urlsplit(url)
        if parts.scheme not in PORTS or not parts.netloc:
            raise ValueError
        if "@" in parts.netloc:
            return "DENY", "userinfo"
        host = dns_name(parts.hostname)
        if parts.netloc.endswith(":") or "[" in parts.netloc or "]" in parts.netloc:
            raise ValueError
        port = parts.port
        if port == 0:
            raise ValueError
    except ValueError:
        return "INVALID", "bad_url"
    if port is not None and port != PORTS[parts.scheme]:
        return "DENY", "port"
    if host in domains or (allow_subdomains and any(host.endswith("." + d) for d in domains)):
        return "ALLOW", "match"
    return "DENY", "domain"


# Только статические учебные строки с зарезервированными именами.
# Не принимают адреса оператора и не передаются сетевому клиенту.
SAMPLES = (
    ("Пользователь", "https://shop.example@other.invalid/"),
    ("Учётные данные", "https://shop.example:443@other.invalid/"),
    ("Часть длинного имени", "https://shop.example.other.invalid/"),
    ("Совпадение начала имени", "https://shop.exampleother.invalid/"),
    ("Имя в пути", "https://other.invalid/shop.example"),
    ("Имя в параметре", "https://other.invalid/?next=shop.example"),
    ("Кодированная точка", "https://shop.example%2eother.invalid/"),
)
CONTROLS = (
    ("Разрешённый адрес", "https://shop.example/"),
    ("Разрешённый адрес с путём", "https://shop.example/orders"),
)


def demo():
    """Сравнить два простых предиката. Это не вызов browser-use или check_url."""
    def row(label, value):
        host = urlsplit(value).hostname
        prefix = value.startswith("https://shop.example")
        match = host == "shop.example"
        return {"case": label, "sample": value, "python_host": host,
                "prefix_match": prefix, "hostname_match": match,
                "different": prefix != match}

    rows = [row(*case) for case in SAMPLES]
    controls = [row(*case) for case in CONTROLS]
    return {"status": "DEMO", "rows": rows, "total": len(rows),
            "differences": sum(r["different"] for r in rows), "controls": controls}


class QuietParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse по умолчанию повторяет неизвестные параметры, включая секреты.
        raise ValueError


def run(argv):
    parser = QuietParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--demo", action="store_true", help="7 учебных примеров и 2 контрольных")
    mode.add_argument("--url", help="один несекретный тестовый URL")
    mode.add_argument("--stdin", action="store_true", help="прочитать одну строку из stdin")
    parser.add_argument("--allow", action="append", default=[], metavar="DOMAIN",
                        help="домен без схемы, можно повторять")
    parser.add_argument("--allow-subdomains", action="store_true", help="разрешить и поддомены")
    parser.add_argument("--json", action="store_true", help="отчёт JSON")
    try:
        a = parser.parse_args(argv)
        if a.demo:
            if a.allow or a.allow_subdomains:
                raise ValueError
            return demo()
        if not a.allow:
            raise ValueError
    except ValueError:
        return {"status": "INVALID", "reason": "arguments"}
    value = a.url
    if a.stdin:
        try:
            value = sys.stdin.read(LIMIT + 3).removesuffix("\n").removesuffix("\r")
        except (OSError, UnicodeError):
            return {"status": "INVALID", "reason": "stdin"}
        if not value or "\n" in value or "\r" in value:
            return {"status": "INVALID", "reason": "stdin"}
    status, reason = check_url(value, a.allow, a.allow_subdomains)
    return {"status": status, "reason": reason}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    result = run(argv)
    status = result["status"]
    result.update(schema_version=2, exit_code=CODES[status])
    if "--json" in argv:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif status == "DEMO":
        print("Учебный набор. Префикс и hostname в Python")
        for group in ("rows", "controls"):
            if group == "controls":
                print("\nОтдельные положительные контроли")
            for row in result[group]:
                print(f"{row['case']}  {row['sample']}")
                print(f"  hostname={row['python_host']}  префикс={row['prefix_match']}  имя={row['hostname_match']}")
        print(f"\nРасхождения в основной группе — {result['differences']} из {result['total']}.")
        print("Приложение и браузер не тестировались.")
    else:
        print(f"{status} — {MESSAGES[result['reason']]}")
    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
