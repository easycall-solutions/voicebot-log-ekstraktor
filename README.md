# Logi aplikacji z Kibany

Mały skrypt w Dockerze do czytania logów aplikacji. **Tylko odczyt**: jedyne zapytanie, jakie wysyła,
to `GET …/_search` przez proxy Kibany, zaszyte na stałe w kodzie.

Potrzebny jest Docker i włączony VPN.

## Uruchamianie

```bash
docker compose run --rm logi
docker compose run --rm logi --tenant malwita --od "2026-12-14" --do "2026-12-15"
docker compose run --rm logi --serwis dolmed --od "2026-12-14 10:00" --do "2026-12-14 10:10"
```

Obraz zbuduje się przy pierwszym uruchomieniu. Zmiany w `logi.py` działają od razu, bez budowania.

## Tryby

| Co podasz | Co dostaniesz |
|---|---|
| nic | serwis dolmed + tenant dolmed, od dzisiejszej północy do teraz |
| `--tenant` (opcjonalnie z `--serwis`) | linie z tenantId `[tenant]` oraz linie bez niego, ale z conversationId rozmowy tego tenanta `[rozmowa]`; bez dat: dzisiejszy dzień |
| samo `--serwis` | wszystko z serwisu, od wszystkich tenantów, sklejone we wpisy; `--od` i `--do` są wymagane |

## Parametry

| Parametr | Znaczenie | Domyślnie |
|---|---|---|
| `--srodowisko` | środowisko ze słownika | `prod` |
| `--tenant` | skrót albo UUID | – |
| `--serwis` | skrót albo pełna nazwa kontenera | – |
| `--od` | początek okna, włącznie | dzisiejsza północ |
| `--do` | koniec okna, **wyłącznie** | teraz |
| `--limit` | ile najnowszych wpisów pokazać, `0` = wszystkie | `200` |
| `--poziom` | dokładnie te poziomy, np. `ERROR` albo `WARN,ERROR` | wszystkie |
| `--szukaj` | tekst we wpisie, wielkość liter bez znaczenia | – |
| `--pelne` | całe wpisy zamiast początku | nie |
| `--plik` | zapis do `wyniki/`: wszystkie pasujące wpisy w całości, bez `--limit` | nie |
| `--wymus` | pobieranie także powyżej 200 000 linii | nie |

Daty są w czasie polskim: `2026-12-14` (północ) albo `"2026-12-14 10:00"`.
Wartości domyślne to stałe na górze `logi.py`. Jeśli włączysz tam przełącznik (np. `PELNE = True`),
pojedyncze uruchomienie wyłączysz przez `--no-pelne`.

## Wynik

`data i godzina  serwis  poziom  znacznik  treść`, od najstarszego, a na końcu podsumowanie.

- Bez `--pelne` widać początek wpisu; `(+N linii)` to liczba linii, których nie pokazano.
- W trybie serwisu znacznik to skrót tenanta, jeśli we wpisie jest jego UUID. Wpisy bez UUID mają `-`:
  nie wiadomo, czyje są.
- `[ciąg dalszy wpisu sprzed okna]` oznacza linie, których nagłówek jest przed `--od`.
  Podobnie ostatni wpis może być ucięty przez `--do`.
- Sklejanie działa tylko w trybie serwisu. Z `--tenant` każda linia jest osobnym wpisem, więc linie
  bez nagłówka nie mają poziomu i `--poziom` je pomija.
- Rozmowa jest rozpoznawana, jeśli jej conversationId wystąpił razem z tenantId w podanym oknie.

## Jak dopisać

W słownikach na górze `logi.py`:

```python
SRODOWISKA = {"prod": "http://…", "test": "http://adres:port"}
TENANCI = {"skrot": "UUID tenanta małymi literami"}
SERWISY = {"skrot": "pełna-nazwa-kontenera"}
```

## Dane pacjentów

Logi nie są maskowane i zawierają dane pacjentów. Katalog `wyniki/` jest w `.gitignore`
i `.dockerignore`, a pliki może czytać tylko właściciel. Usuwaj je, gdy przestaną być potrzebne.

## Problemy

- **„sprawdź VPN”**: brak połączenia z Kibaną.
- **Nic nie znaleziono**: `voicebot-logstash-*` (backend i inne) sięga ok. 15 dni wstecz,
  `voicebot-plugins-logstash-*` (pluginy) ok. 30.
