#!/usr/bin/env python3
"""Czytanie logów aplikacji z Kibany. TYLKO ODCZYT: jedyne wywołanie to GET .../_search."""

import argparse
import http.client
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlencode, urlsplit
from zoneinfo import ZoneInfo

# ───────────────────────── Ustawienia domyślne ─────────────────────────
# Każde można nadpisać parametrem o tej samej nazwie (--tenant, --od, ...).

SRODOWISKO = "prod"
TENANT = "dolmed"  # TENANT i SERWIS działają tylko, gdy nie podasz ani --tenant, ani --serwis
SERWIS = "dolmed"
OD = None          # None = dzisiejsza północ
DO = None          # None = teraz
LIMIT = 200        # ile najnowszych wpisów pokazać; 0 = bez limitu
POZIOM = None      # np. "ERROR" albo "WARN,ERROR"
SZUKAJ = None      # zwykły tekst, wielkość liter bez znaczenia
PELNE = False      # True = całe wpisy zamiast początku
PLIK = False       # True = zapisz pełny wynik do wyniki/
WYMUS = False      # True = pobieraj także powyżej PROG_LINII

# ────────────────────────────── Słowniki ───────────────────────────────

SRODOWISKA = {
    "prod": "http://10.17.0.2:30126",
}

TENANCI = {
    "dolmed": "f4239220-d66f-4895-b195-b59a63f3f3f1",
    "malwita": "d30723f0-0131-46f6-bd23-8864d17e0eec",
}

SERWISY = {
    "dolmed": "campaigns-plugin-dolmed-prod-app",
    "lab-bit": "campaigns-plugin-dolmed-prod-app",
    "osoz": "campaigns-plugin-osoz-prod-app",
    "mydr": "campaigns-plugin-mydr-prod-app",
    "backend": "voicebot-backend-prod-app",
    "campaigns": "campaigns-backend-prod-app",
    "kamsoft": "kamsoft-queues-prod-app",
}

# ───────────────────────────── Stałe techniczne ────────────────────────

PROG_LINII = 200_000        # powyżej tylu linii wymagane jest --wymus
POCZATEK_ZNAKOW = 240       # długość początku wpisu bez --pelne
PACZKA_ROZMOW = 20          # o tyle conversationId pytamy naraz
ROZMIAR_STRONY = 10_000     # maksimum Elasticsearcha na jedno zapytanie
TIMEOUT_POLACZENIA = 8      # sekundy na nawiązanie połączenia
TIMEOUT_ODPOWIEDZI = 120    # sekundy na odpowiedź

# Tylko odczyt: metoda i ścieżka są stałe, nie zależą od żadnego parametru.
METODA = "GET"
SCIEZKA = "voicebot-logstash-*,voicebot-plugins-logstash-*/_search"

STREFA = ZoneInfo("Europe/Warsaw")
KATALOG = Path(__file__).resolve().parent
WYNIKI = KATALOG / "wyniki"

POLE_SERWISU = "kubernetes.container_name"
POLE_PODA = "kubernetes.pod_name"

UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
ROZMOWA = re.compile(r"s0ezparl26_\d+\.\d+")
# 2026-12-14T17:35:03.386+01:00  INFO 1 --- [aplikacja] [wątek] logger : treść
NAGLOWEK = re.compile(
    r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[.,]\d+(?:Z|[+-]\d\d:?\d\d)\s+"
    r"(?P<poziom>TRACE|DEBUG|INFO|WARN|ERROR|FATAL)\s+\d+ --- (?P<reszta>.*)",
    re.DOTALL,
)
# Z reszty nagłówka zostawiamy wątek, logger i treść. Nazwa aplikacji powtarza serwis,
# a niektóre serwisy (np. campaigns) w ogóle jej nie logują.
RESZTA = re.compile(
    r"(?:\[[^\]]*\]\s*)?\[\s*(?P<watek>[^\]]*?)\s*\]\s*(?P<logger>\S+)\s*: ?(?P<tresc>.*)", re.DOTALL
)


class Blad(Exception):
    """Błąd pokazywany użytkownikowi jako zwykły komunikat."""


def info(tekst):
    print(tekst, file=sys.stderr, flush=True)


def liczba(n):
    return f"{n:,}".replace(",", " ")


# ────────────────────────────── Kibana ─────────────────────────────────


class Kibana:
    def __init__(self, adres):
        self.adres = adres

    def szukaj(self, zapytanie):
        """Jedyne miejsce, które łączy się z siecią."""
        u = urlsplit(self.adres)
        klasa = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
        url = f"{u.path.rstrip('/')}/api/console/proxy?" + urlencode({"method": METODA, "path": SCIEZKA})
        polaczenie = klasa(u.hostname, u.port, timeout=TIMEOUT_POLACZENIA)
        try:
            try:
                polaczenie.connect()
            except OSError as e:
                raise Blad(f"Brak połączenia z Kibaną ({self.adres}): sprawdź VPN. [{e}]")
            polaczenie.sock.settimeout(TIMEOUT_ODPOWIEDZI)
            try:
                # POST dotyczy tylko proxy Kibany; do Elasticsearcha idzie METODA, czyli GET.
                polaczenie.request(
                    "POST", url, json.dumps(zapytanie).encode(),
                    {"kbn-xsrf": "true", "Content-Type": "application/json"},
                )
                odpowiedz = polaczenie.getresponse()
                status, tresc = odpowiedz.status, odpowiedz.read()
            except TimeoutError:
                raise Blad(
                    f"Kibana ({self.adres}) nie odpowiedziała w {TIMEOUT_ODPOWIEDZI} s: "
                    "sprawdź VPN albo zawęź okno."
                )
            except (OSError, http.client.HTTPException) as e:
                raise Blad(f"Połączenie z Kibaną ({self.adres}) zostało przerwane: sprawdź VPN. [{e!r}]")
        finally:
            polaczenie.close()

        try:
            dane = json.loads(tresc)
        except ValueError:
            dane = None
        if status != 200 or not isinstance(dane, dict) or "hits" not in dane:
            raise Blad(
                f"Nieoczekiwana odpowiedź z {self.adres} (HTTP {status}): "
                + tresc[:500].decode("utf-8", "replace")
            )
        if dane.get("timed_out") or dane.get("_shards", {}).get("failed"):
            raise Blad("Elasticsearch zwrócił niepełne wyniki (timeout lub błąd części indeksów). Spróbuj ponownie.")
        return dane

    def policz(self, warunki):
        dane = self.szukaj({"size": 0, "track_total_hits": True, "query": {"bool": warunki}})
        return dane["hits"]["total"]["value"]

    def linie(self, warunki, postep=None):
        """Wszystkie linie spełniające warunki, od najstarszej.

        Elasticsearch trzyma @timestamp z dokładnością do milisekundy (nanosekundy są tylko
        w _source), a w jednej milisekundzie bywają setki linii. Dlatego stronicowanie ma
        dodatkowe klucze _seq_no i _index (samo @timestamp gubiłoby linie na granicy stron),
        a kolejność wewnątrz milisekundy ustalamy tutaj, po nanosekundach.
        """
        zapytanie = {
            "size": ROZMIAR_STRONY,
            "track_total_hits": False,
            "_source": ["log", "@timestamp", "logtag", POLE_SERWISU, POLE_PODA],
            "query": {"bool": warunki},
            "sort": [
                {"@timestamp": {"order": "asc", "format": "strict_date_optional_time_nanos"}},
                {"_seq_no": "asc"},
                {"_index": "asc"},
            ],
        }
        ta_sama_ms, ms, pobrano = [], None, 0
        while True:
            trafienia = self.szukaj(zapytanie)["hits"]["hits"]
            for t in trafienia:
                if t["sort"][0] != ms:
                    yield from sorted(ta_sama_ms, key=lambda l: l.klucz)
                    ta_sama_ms, ms = [], t["sort"][0]
                ta_sama_ms.append(Linia(t))
            pobrano += len(trafienia)
            if postep:
                postep(pobrano)
            if len(trafienia) < ROZMIAR_STRONY:
                break
            zapytanie["search_after"] = trafienia[-1]["sort"]
        yield from sorted(ta_sama_ms, key=lambda l: l.klucz)


@lru_cache(maxsize=4096)
def sekundy(tekst):
    return int(datetime.fromisoformat(tekst).timestamp())


def nanosekundy(znacznik):
    """'2026-12-14T09:02:41.111998977+00:00' -> liczba nanosekund od 1970 r."""
    m = re.fullmatch(r"([^.]+?)(?:\.(\d+))?(Z|[+-]\d\d:?\d\d)", znacznik)
    return sekundy(m[1] + m[3].replace("Z", "+00:00")) * 10**9 + int((m[2] or "0")[:9].ljust(9, "0"))


class Linia:
    """Jeden dokument z Elasticsearcha."""

    __slots__ = ("id", "klucz", "tekst", "niepelna", "serwis", "pod")

    def __init__(self, trafienie):
        z = trafienie["_source"]
        k = z.get("kubernetes") or {}
        _, nr, indeks = trafienie["sort"]
        self.id = (trafienie["_index"], trafienie["_id"])
        self.klucz = (nanosekundy(z["@timestamp"]), nr, indeks)
        self.tekst = (z.get("log") or "").rstrip("\r\n")
        self.niepelna = z.get("logtag") == "P"  # kontener podzielił bardzo długą linię
        self.serwis = k.get("container_name") or "?"
        self.pod = k.get("pod_name") or "?"


# ─────────────────────────────── Wpisy ─────────────────────────────────


class Wpis:
    __slots__ = ("klucz", "serwis", "poziom", "naglowek", "znaczniki", "tekst", "_czesci", "_doklej")

    def __init__(self, linia, znaczniki=()):
        m = NAGLOWEK.match(linia.tekst)
        self.klucz = linia.klucz
        self.serwis = linia.serwis
        self.poziom = m["poziom"] if m else "-"
        self.naglowek = bool(m)
        self.znaczniki = list(znaczniki)
        self.tekst = None
        self._czesci = [linia.tekst]
        self._doklej = linia.niepelna

    def dodaj(self, linia):
        if self._doklej:
            self._czesci[-1] += linia.tekst
        else:
            self._czesci.append(linia.tekst)
        self._doklej = linia.niepelna

    def zamknij(self):
        self.tekst = "\n".join(self._czesci)
        self._czesci = None
        return self

    def pasuje(self, poziomy, szukaj):
        return (not poziomy or self.poziom in poziomy) and (not szukaj or szukaj in self.tekst.lower())

    def tresc(self):
        m = NAGLOWEK.match(self.tekst) if self.naglowek else None
        if not m:
            return self.tekst
        r = RESZTA.match(m["reszta"])
        return f"[{r['watek']}] {r['logger']} : {r['tresc']}" if r else m["reszta"]

    def formatuj(self, pelne):
        ns = self.klucz[0]
        czas = datetime.fromtimestamp(ns // 10**9, STREFA).strftime("%Y-%m-%d %H:%M:%S")
        znaczniki = "".join(f"[{z}]" for z in self.znaczniki) or "-"
        tresc = self.tresc() if pelne else poczatek(self.tresc())
        return f"{czas}.{ns // 10**6 % 1000:03d}  {self.serwis}  {self.poziom:<5}  {znaczniki}  {tresc}"


def poczatek(tresc):
    """Początek wpisu w jednym wierszu i liczba linii, których nie widać."""
    linie = tresc.split("\n")
    wynik = linie[0].rstrip()
    uzyte = 1
    while uzyte < len(linie) and len(wynik) + 1 + len(linie[uzyte].strip()) <= POCZATEK_ZNAKOW:
        wynik = f"{wynik} {linie[uzyte].strip()}".rstrip()
        uzyte += 1
    if len(wynik) > POCZATEK_ZNAKOW:
        wynik = f"{wynik[:POCZATEK_ZNAKOW]}… (+{liczba(len(wynik) - POCZATEK_ZNAKOW)} znaków)"
    if uzyte < len(linie):
        wynik += f" (+{liczba(len(linie) - uzyte)} linii)"
    return wynik


def sklej(linie):
    """Skleja linie w wpisy, osobno dla każdego poda. Oddaje wpisy w chwili ich zamknięcia."""
    otwarte = {}
    for linia in linie:
        wpis = otwarte.get(linia.pod)
        if wpis and (wpis._doklej or not NAGLOWEK.match(linia.tekst)):
            wpis.dodaj(linia)
            continue
        if wpis:
            yield wpis.zamknij()
        otwarte[linia.pod] = wpis = Wpis(linia)
        if not wpis.naglowek:
            wpis.znaczniki.append("ciąg dalszy wpisu sprzed okna")
    for wpis in otwarte.values():
        yield wpis.zamknij()


# ─────────────────────────────── Tryby ─────────────────────────────────


def fraza(tekst):
    return {"match_phrase": {"log": tekst}}


def warunki_okna(u):
    def utc(d):
        return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    return [{"range": {"@timestamp": {"gte": utc(u.od), "lt": utc(u.do)}}}]


def warunek_serwisu(u):
    return [{"term": {f"{POLE_SERWISU}.keyword": u.serwis}}] if u.serwis else []


def sprawdz_prog(ile, u):
    if ile > PROG_LINII and not u.wymus:
        raise Blad(
            f"W oknie {opis_okna(u)} jest {liczba(ile)} linii, a próg to {liczba(PROG_LINII)}. "
            "Podaj węższe okno (--od, --do) albo dodaj --wymus."
        )


def licznik_postepu(razem):
    def pokaz(pobrano):
        if razem > ROZMIAR_STRONY:
            info(f"  pobrano {liczba(pobrano)} z {liczba(razem)} linii")

    return pokaz


def tryb_tenanta(kibana, u):
    """Linie z tenantId oraz linie bez niego, ale z conversationId rozmowy tego tenanta."""
    okno = warunki_okna(u)
    z_tenantem = {"filter": okno + [fraza(u.tenant)]}
    ile = kibana.policz(z_tenantem)
    sprawdz_prog(ile, u)

    # conversationId zbieramy ze wszystkich serwisów, a --serwis zawęża dopiero wynik:
    # tenantId i conversationId mogą wystąpić razem tylko w innym serwisie.
    rozmowy, wpisy = set(), []
    for linia in kibana.linie(z_tenantem, licznik_postepu(ile)):
        if u.tenant not in linia.tekst.lower():
            continue
        rozmowy.update(ROZMOWA.findall(linia.tekst))
        if not u.serwis or linia.serwis == u.serwis:
            wpisy.append(Wpis(linia, ["tenant"]).zamknij())
    ile_tenant = len(wpisy)

    lista = sorted(rozmowy)
    paczki = [
        {
            "filter": okno + warunek_serwisu(u)
            + [{"bool": {"should": [fraza(r) for r in lista[i:i + PACZKA_ROZMOW]], "minimum_should_match": 1}}],
            "must_not": [fraza(u.tenant)],
        }
        for i in range(0, len(lista), PACZKA_ROZMOW)
    ]
    liczby = [kibana.policz(p) for p in paczki]
    sprawdz_prog(ile + sum(liczby), u)

    widziane = set()  # jedna linia może mieć conversationId z dwóch paczek
    for paczka, ile_w_paczce in zip(paczki, liczby):
        if not ile_w_paczce:
            continue
        for linia in kibana.linie(paczka):
            if linia.id in widziane or u.tenant in linia.tekst.lower():
                continue
            if rozmowy.isdisjoint(ROZMOWA.findall(linia.tekst)):
                continue
            widziane.add(linia.id)
            wpisy.append(Wpis(linia, ["rozmowa"]).zamknij())

    opis = (
        f"{liczba(len(wpisy))} ({liczba(ile_tenant)} [tenant] + {liczba(len(widziane))} [rozmowa]; "
        f"rozmowy tenanta w oknie: {liczba(len(rozmowy))})"
    )
    pasujace = [w for w in wpisy if w.pasuje(u.poziomy, u.szukaj)]
    return sorted(pasujace, key=lambda w: w.klucz), len(pasujace), len(wpisy), opis


def tryb_serwisu(kibana, u):
    """Wszystkie linie serwisu, sklejone we wpisy."""
    warunki = {"filter": warunki_okna(u) + warunek_serwisu(u)}
    ile = kibana.policz(warunki)
    sprawdz_prog(ile, u)

    pobrano = 0

    def liczone():
        nonlocal pobrano
        for linia in kibana.linie(warunki, licznik_postepu(ile)):
            pobrano += 1
            yield linia

    skroty = {uuid: skrot for skrot, uuid in TENANCI.items()}
    # Do pliku idą wszystkie wpisy, na ekran tylko najnowsze, więc bez --plik resztę zwalniamy.
    trzymaj = u.limit if u.limit and not u.plik else None
    wpisy, wszystkie, pasujace, naglowki = [], 0, 0, 0
    for wpis in sklej(liczone()):
        wszystkie += 1
        naglowki += wpis.naglowek
        if not wpis.pasuje(u.poziomy, u.szukaj):
            continue
        pasujace += 1
        male = wpis.tekst.lower()
        wpis.znaczniki += [skrot for uuid, skrot in skroty.items() if uuid in male]
        wpisy.append(wpis)
        if trzymaj and len(wpisy) >= 2 * trzymaj + 1000:
            wpisy = sorted(wpisy, key=lambda w: w.klucz)[-trzymaj:]

    if pobrano != ile:
        info(f"Uwaga: policzono {liczba(ile)} linii, a pobrano {liczba(pobrano)} (logi mogły jeszcze napływać).")
    if pobrano and not naglowki:
        info(
            "Uwaga: w oknie nie ma ani jednego nagłówka wpisu. Albo okno leży w środku długiego wpisu "
            "(poszerz je), albo ten serwis loguje w innym formacie (użyj --pelne)."
        )
    return sorted(wpisy, key=lambda w: w.klucz), pasujace, wszystkie, f"{liczba(pobrano)} (przed sklejeniem)"


# ───────────────────────────── Parametry ───────────────────────────────


def data(tekst):
    """Data w czasie polskim; sama data oznacza północ."""
    try:
        d = datetime.fromisoformat(tekst.strip())
    except ValueError:
        raise Blad(f'Niepoprawna data "{tekst}". Użyj RRRR-MM-DD albo "RRRR-MM-DD GG:MM[:SS]".')
    return d.astimezone(STREFA) if d.tzinfo else d.replace(tzinfo=STREFA)


def opis_okna(u):
    def f(d):
        ms = f".{d.microsecond // 1000:03d}" if d.microsecond else ""
        return d.strftime("%Y-%m-%d %H:%M:%S") + ms

    return f"{f(u.od)} – {f(u.do)}"


def parametry():
    p = argparse.ArgumentParser(
        prog="logi", allow_abbrev=False,
        description="Czytanie logów aplikacji z Kibany (tylko odczyt). Daty w czasie polskim.",
        epilog=f"Tenanci: {', '.join(TENANCI)}. Serwisy: {', '.join(SERWISY)}.",
    )
    przelacznik = argparse.BooleanOptionalAction
    p.add_argument("--srodowisko", default=SRODOWISKO, choices=list(SRODOWISKA))
    p.add_argument("--tenant", help="skrót albo UUID")
    p.add_argument("--serwis", help="skrót albo pełna nazwa kontenera")
    p.add_argument("--od", default=OD, help="początek okna, włącznie; domyślnie dzisiejsza północ")
    p.add_argument("--do", default=DO, help="koniec okna, wyłącznie; domyślnie teraz")
    p.add_argument("--limit", type=int, default=LIMIT, help="ile najnowszych wpisów pokazać; 0 = wszystkie")
    p.add_argument("--poziom", default=POZIOM, help="np. ERROR albo WARN,ERROR")
    p.add_argument("--szukaj", default=SZUKAJ, help="tekst we wpisie, wielkość liter bez znaczenia")
    p.add_argument("--pelne", action=przelacznik, default=PELNE, help="całe wpisy zamiast początku")
    p.add_argument("--plik", action=przelacznik, default=PLIK, help="zapisz pełny wynik do wyniki/")
    p.add_argument("--wymus", action=przelacznik, default=WYMUS, help=f"pobieraj także powyżej {PROG_LINII} linii")
    u = p.parse_args()

    if u.tenant is None and u.serwis is None:
        u.tenant, u.serwis = TENANT, SERWIS
    if not u.tenant and not u.serwis:
        raise Blad("Podaj --tenant lub --serwis.")
    if u.limit < 0:
        raise Blad("--limit nie może być ujemny (0 = wszystkie).")

    u.nazwa = "_".join(f"{k}-{v}" for k, v in (("tenant", u.tenant), ("serwis", u.serwis)) if v)
    if u.tenant:
        u.tenant = TENANCI.get(u.tenant.lower(), u.tenant.lower())
        if not UUID.fullmatch(u.tenant):
            raise Blad(f'Nieznany tenant "{u.tenant}". Podaj UUID albo skrót: {", ".join(TENANCI)}.')
    if u.serwis:
        u.serwis = SERWISY.get(u.serwis.lower(), u.serwis)

    poziomy = {"TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"}
    u.poziomy = {x.strip().upper() for x in (u.poziom or "").split(",") if x.strip()}
    if u.poziomy - poziomy:
        raise Blad(f"Nieznany poziom: {', '.join(sorted(u.poziomy - poziomy))}.")
    u.szukaj = (u.szukaj or "").lower()

    if not u.tenant and not (u.od and u.do):
        raise Blad("Dla samego --serwis podaj --od i --do.")
    teraz = datetime.now(STREFA)
    u.od = data(u.od) if u.od else teraz.replace(hour=0, minute=0, second=0, microsecond=0)
    u.do = data(u.do) if u.do else teraz.replace(microsecond=0) + timedelta(seconds=1)
    if u.od >= u.do:
        raise Blad(f"Puste okno {opis_okna(u)}: --od musi być wcześniejsze niż --do.")
    return u


# ─────────────────────────────── Wynik ─────────────────────────────────


def zapisz(wpisy, podsumowanie, u):
    WYNIKI.mkdir(mode=0o700, exist_ok=True)
    nazwa = re.sub(r"[^\w.-]", "_", f"{datetime.now(STREFA):%Y-%m-%d_%H-%M-%S-%f}_{u.nazwa}.txt")
    # W logach są dane pacjentów: plik czyta tylko właściciel.
    deskryptor = os.open(WYNIKI / nazwa, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with open(deskryptor, "w", encoding="utf-8", errors="backslashreplace") as f:
        for w in wpisy:
            f.write(w.formatuj(pelne=True) + "\n")
        f.write(f"\n{podsumowanie}\n")
    return f"wyniki/{nazwa}"


def uprawnienia_wlasciciela():
    """Kontener startuje jako root; dalej działamy jako właściciel katalogu projektu."""
    if os.geteuid() == 0:
        wlasciciel = os.stat(KATALOG)
        os.setgroups([])
        os.setgid(wlasciciel.st_gid)
        os.setuid(wlasciciel.st_uid)


def main():
    uprawnienia_wlasciciela()
    sys.stdout.reconfigure(errors="backslashreplace")
    u = parametry()
    kibana = Kibana(SRODOWISKA[u.srodowisko])
    info(f"Szukam: {u.nazwa}, okno {opis_okna(u)}")
    wpisy, pasujace, wszystkie, linie = (tryb_tenanta if u.tenant else tryb_serwisu)(kibana, u)

    pokazane = wpisy[-u.limit:] if u.limit else wpisy
    podsumowanie = [
        f"Linie:    {linie}",
        f"Wpisy:    {liczba(wszystkie)}"
        + (f", pasujące do filtrów: {liczba(pasujace)}" if u.poziomy or u.szukaj else ""),
    ]
    okno = f"Okno:     {opis_okna(u)} (czas polski, koniec wyłącznie)"
    plik = None
    if u.plik:
        plik = zapisz(wpisy, "\n".join([*podsumowanie, f"Zapisano: {liczba(len(wpisy))}", okno]), u)

    for w in pokazane:
        print(w.formatuj(u.pelne))
    print("─" * 60)
    print(*podsumowanie, sep="\n")
    print(f"Pokazano: {liczba(len(pokazane))}" + (" najnowszych" if len(pokazane) < pasujace else ""))
    print(okno)
    if plik:
        print(f"Plik:     {plik} ({liczba(len(wpisy))} wpisów)")
    if not wszystkie:
        print("Nic nie znaleziono. Sprawdź nazwę serwisu i okno: backend ma logi z ok. 15 dni, pluginy z ok. 30.")
    sys.stdout.flush()


if __name__ == "__main__":
    try:
        main()
    except Blad as e:
        sys.exit(f"Błąd: {e}")
    except BrokenPipeError:  # np. "| head"
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    except KeyboardInterrupt:
        sys.exit("\nPrzerwano.")
