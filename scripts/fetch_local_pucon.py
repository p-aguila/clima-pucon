#!/usr/bin/env python3
"""Ingesta automatizada de estaciones DMC, WRF-DMC (opcional), RedMeteo (opcional)
y referencia Open-Meteo para el monitoreo local de la cuenca de Pucón, Chile.

Solo utiliza la biblioteca estándar de Python 3 (sin dependencias externas).
Nunca expone credenciales (DMC_USER / DMC_TOKEN) en logs ni en el JSON generado.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PUCON_LAT = -39.2822
PUCON_LON = -71.9543

DMC_STATIONS: Dict[str, Dict[str, Any]] = {
    "390056": {
        "code": "390056",
        "name": "Pucón Aeródromo",
        "agency": "DMC",
        "role": "center",
        "lat": -39.291,
        "lon": -71.917,
        "elevation_m": 268,
    },
    "390028": {
        "code": "390028",
        "name": "Villarrica",
        "agency": "DMC",
        "role": "upstream_west",
        "lat": -39.279,
        "lon": -72.226,
        "elevation_m": 393,
    },
    "390046": {
        "code": "390046",
        "name": "Pucón, Cordillera",
        "agency": "DMC",
        "role": "east_mountain",
        "lat": -39.356,
        "lon": -71.768,
        "elevation_m": 444,
    },
    "390941": {
        "code": "390941",
        "name": "Pucón DGA",
        "agency": "DGA/DMC",
        "role": "center_rain",
        "lat": -39.277,
        "lon": -71.976,
        "elevation_m": 230,
    },
}

REDMETEO_TARGETS: Dict[str, Dict[str, Any]] = {
    "RMCL0186": {
        "code": "RMCL0186",
        "name": "Villarrica - Putue Alto",
        "agency": "RedMeteo",
        "role": "upstream_west",
        "lat": -39.2442,
        "lon": -72.303,
        "elevation_m": 250,
    },
    "RMCL0168": {
        "code": "RMCL0168",
        "name": "Loncoche",
        "agency": "RedMeteo",
        "role": "upstream_sw",
        "lat": -39.367,
        "lon": -72.631,
        "elevation_m": 115,
    },
}

_FLOAT_RE = re.compile(r"[-+]?\d+(?:[.,]\d+)?")
_REDACT_RE = re.compile(r"((?:[?&]|\b)(?:usuario|token|api[_-]?key|key)=)[^&\s'\"]+", re.IGNORECASE)


def redact_secrets(text: str) -> str:
    """Elimina parámetros sensibles de URLs o mensajes de error."""
    if not text:
        return ""
    return _REDACT_RE.sub(r"\1[REDACTED]", str(text))


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_number(value: Any, allow_kt_to_kmh: bool = False) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    s = str(value).strip()
    if not s or s.lower() in {"-", "--", "n/a", "na", "null", "none", "s/d", "sd"}:
        return None
    match = _FLOAT_RE.search(s)
    if not match:
        return None
    num = float(match.group(0).replace(",", "."))
    if allow_kt_to_kmh and re.search(r"\b(kt|kts|nudo|nudos|knot|knots)\b", s, re.IGNORECASE):
        num *= 1.852
    return round(num, 2)


def parse_timestamp(raw: Any) -> Optional[dt.datetime]:
    if not raw:
        return None
    s = str(raw).strip()
    if not s:
        return None
    # Normalizar formatos comunes de DMC ("2026-12-21 20:45:00" o ISO con Z)
    normalized = s.replace("Z", "+00:00")
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%d-%m-%Y %H:%M:%S",
        "%d-%m-%Y %H:%M",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M",
    ):
        try:
            parsed = dt.datetime.strptime(s, fmt)
            return parsed.replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    try:
        parsed = dt.datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def pick_first(record: Dict[str, Any], keys: Tuple[str, ...]) -> Any:
    for k in keys:
        if k in record and record[k] not in (None, ""):
            return record[k]
    # Búsqueda insensible a mayúsculas como respaldo
    lower_map = {str(k).lower(): v for k, v in record.items()}
    for k in keys:
        lk = k.lower()
        if lk in lower_map and lower_map[lk] not in (None, ""):
            return lower_map[lk]
    return None


def fetch_json_safe(
    url: str, timeout: int = 20, allow_dmc_ssl_fallback: bool = True
) -> Tuple[Optional[Any], Optional[str], bool]:
    """Realiza HTTP GET JSON con protección contra fugas de credenciales en errores."""
    headers = {
        "User-Agent": "ClimaPuconBot/1.0 (+https://p-aguila.github.io/clima-pucon/)",
        "Accept": "application/json, text/plain, */*",
    }
    req = urllib.request.Request(url, headers=headers)
    parsed_host = (urllib.parse.urlparse(url).hostname or "").lower()
    ssl_relaxed = False

    def _do_request(ctx: Optional[ssl.SSLContext]) -> Any:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw)

    try:
        return _do_request(None), None, ssl_relaxed
    except urllib.error.URLError as exc:
        reason = exc.reason
        is_ssl_err = isinstance(reason, ssl.SSLCertVerificationError) or (
            isinstance(reason, ssl.SSLError) and "CERTIFICATE_VERIFY_FAILED" in str(reason)
        )
        if is_ssl_err and allow_dmc_ssl_fallback and parsed_host.endswith("meteochile.gob.cl"):
            try:
                insecure_ctx = ssl.create_default_context()
                insecure_ctx.check_hostname = False
                insecure_ctx.verify_mode = ssl.CERT_NONE
                ssl_relaxed = True
                return _do_request(insecure_ctx), None, ssl_relaxed
            except Exception as retry_exc:
                return None, redact_secrets(f"Error tras reintento SSL: {retry_exc}"), ssl_relaxed
        return None, redact_secrets(str(exc)), ssl_relaxed
    except urllib.error.HTTPError as exc:
        return None, redact_secrets(f"HTTP {exc.code}: {exc.reason}"), ssl_relaxed
    except Exception as exc:
        return None, redact_secrets(str(exc)), ssl_relaxed


def _looks_like_ema_record(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    lower_keys = {str(k).lower() for k in obj.keys()}
    return bool(lower_keys & {"momento", "temperatura", "temperatura02mts", "aguacaida", "aguacaidadelminuto"})


def _find_ema_list_recursive(obj: Any, depth: int = 0) -> List[Dict[str, Any]]:
    if depth > 4:
        return []
    if isinstance(obj, list):
        dicts = [r for r in obj if isinstance(r, dict)]
        if dicts and any(_looks_like_ema_record(r) for r in dicts[:3]):
            return dicts
        for item in obj:
            found = _find_ema_list_recursive(item, depth + 1)
            if found:
                return found
    elif isinstance(obj, dict):
        for val in obj.values():
            found = _find_ema_list_recursive(val, depth + 1)
            if found:
                return found
    return []


def extract_records_list(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, list):
        return [r for r in payload if isinstance(r, dict)]
    if not isinstance(payload, dict):
        return []
    for key in (
        "datos",
        "datosEstaciones",
        "datosEstacion",
        "datosRecientes",
        "registros",
        "observaciones",
        "eMA",
        "ema",
        "Cuerpo",
    ):
        val = payload.get(key)
        if isinstance(val, list) and val:
            dicts = [r for r in val if isinstance(r, dict)]
            if dicts and any(_looks_like_ema_record(r) for r in dicts[:3]):
                return dicts
        if isinstance(val, dict):
            for nested_key in ("datos", "registros", "observaciones", "datosRecientes"):
                nested = val.get(nested_key)
                if isinstance(nested, list) and nested:
                    return [r for r in nested if isinstance(r, dict)]
            if _looks_like_ema_record(val):
                return [val]
    return _find_ema_list_recursive(payload, 0)


def parse_dmc_ema_payload(payload: Any, station_meta: Dict[str, Any]) -> Dict[str, Any]:
    """Normaliza la respuesta JSON de getDatosRecientesEma de la DMC."""
    records = extract_records_list(payload)
    if not records:
        if isinstance(payload, dict):
            keys_str = ", ".join(str(k) for k in list(payload.keys())[:8])
            status_val = pick_first(payload, ("status", "estado", "mensaje", "message"))
            detail = f"keys=[{keys_str}]"
            if status_val not in (None, ""):
                detail += f", status={redact_secrets(str(status_val))[:80]}"
        else:
            detail = f"tipo={type(payload).__name__}"
        return {
            **station_meta,
            "available": False,
            "error": redact_secrets(f"Sin registros recientes en respuesta DMC ({detail})"),
        }

    # Ordenar cronológicamente si es posible para soportar orden ascendente o descendente
    with_ts: List[Tuple[Optional[dt.datetime], int, Dict[str, Any]]] = []
    for idx, rec in enumerate(records):
        ts = parse_timestamp(pick_first(rec, ("momento", "fecha", "fechaHora", "timestamp")))
        with_ts.append((ts, idx, rec))

    valid_ts = [item for item in with_ts if item[0] is not None]
    if valid_ts:
        valid_ts.sort(key=lambda x: x[0])  # type: ignore[arg-type, return-value]
        latest_ts, _, latest = valid_ts[-1]
        ordered_records = [(t, r) for t, _, r in valid_ts]
    else:
        latest_ts = None
        latest = records[0]
        ordered_records = [(None, r) for r in records]

    # Buscar metadatos enriquecidos si la DMC los entrega
    esc: Dict[str, Any] = {}
    if isinstance(payload, dict):
        for meta_key in ("datosEstaciones", "datosEstacion", "escEstacion"):
            if isinstance(payload.get(meta_key), dict):
                esc = payload[meta_key]
                break
    estacion_name = esc.get("nombreEstacion") or station_meta["name"]

    temp_c = parse_number(
        pick_first(latest, ("temperatura", "temperatura02Mts", "temperaturaSeca", "temperaturaAire"))
    )
    humidity_pct = parse_number(
        pick_first(latest, ("humedadRelativa", "humedad"))
    )
    wind_kmh = parse_number(
        pick_first(latest, ("fuerzaDelViento", "vientoFuerza", "velocidadViento")),
        allow_kt_to_kmh=True,
    )
    wind_dir_deg = parse_number(
        pick_first(latest, ("direccionDelViento", "vientoDireccion"))
    )
    pressure_hpa = parse_number(
        pick_first(latest, ("presionNivelDelMar", "presionEstacion", "presion"))
    )
    rain_minute = parse_number(pick_first(latest, ("aguaCaidaDelMinuto", "aguaCaidaMinuto")))
    rain_recent_field = parse_number(
        pick_first(latest, ("aguaCaida", "aguaCaidaDelMinuto", "precipitacion"))
    )
    rain_6h_field = parse_number(pick_first(latest, ("aguaCaida6Horas", "aguaCaida6h")))
    rain_24h_field = parse_number(pick_first(latest, ("aguaCaida24Horas", "aguaCaida24h")))

    # Calcular acumulados recientes (3 h y 6 h) si hay marcas temporales
    rain_3h_calc: Optional[float] = None
    rain_6h_calc: Optional[float] = None
    if latest_ts is not None:
        cutoff_3h = latest_ts - dt.timedelta(hours=3)
        cutoff_6h = latest_ts - dt.timedelta(hours=6)
        vals_3h: List[float] = []
        vals_6h: List[float] = []
        for ts, rec in ordered_records:
            if ts is None:
                continue
            r_val = parse_number(
                pick_first(rec, ("aguaCaidaDelMinuto", "aguaCaida", "precipitacion"))
            )
            if r_val is None:
                continue
            if ts >= cutoff_3h:
                vals_3h.append(r_val)
            if ts >= cutoff_6h:
                vals_6h.append(r_val)
        if vals_3h:
            rain_3h_calc = round(sum(vals_3h), 2)
        if vals_6h:
            rain_6h_calc = round(sum(vals_6h), 2)

    rain_recent_mm = rain_minute if rain_minute is not None else rain_recent_field
    rain_6h_mm = rain_6h_field if rain_6h_field is not None else rain_6h_calc

    return {
        **station_meta,
        "name": station_meta["name"],
        "dmc_station_name": str(estacion_name),
        "available": True,
        "observed_at_utc": latest_ts.replace(microsecond=0).isoformat().replace("+00:00", "Z") if latest_ts else None,
        "records_count": len(records),
        "temp_c": temp_c,
        "humidity_pct": humidity_pct,
        "wind_kmh": wind_kmh,
        "wind_dir_deg": wind_dir_deg,
        "pressure_hpa": pressure_hpa,
        "rain_recent_mm": rain_recent_mm,
        "rain_3h_mm": rain_3h_calc,
        "rain_6h_mm": rain_6h_mm,
        "rain_24h_mm": rain_24h_field,
    }


def _classify_wrf_element(elem_meta: Dict[str, Any]) -> Optional[str]:
    sigla = str(elem_meta.get("sigla") or "").strip().lower()
    campo = str(elem_meta.get("campo") or "").strip().lower()
    nombre = str(elem_meta.get("nombre") or "").strip().lower()
    combined = f"{sigla} {campo} {nombre}"

    # Excluir punto de rocío y dirección de viento
    if any(x in combined for x in ("rocio", "rocío", "dew")) or sigla == "td":
        return "dewpoint"
    if any(x in combined for x in ("direc", "dir_")) or sigla == "dd":
        return "wind_dir"

    if sigla == "t" or "temperatura" in nombre or campo.startswith("ts_"):
        return "temperature_2m"
    if sigla in ("rr", "pp", "pr", "pcp") or any(x in combined for x in ("precipit", "agua ca", "aguacaida", "lluvia", "rain")):
        return "precipitation"
    if sigla in ("ff", "vv", "w") or any(x in combined for x in ("viento", "wind", "velocidad", "fuerza")):
        return "wind_speed_10m"
    return None


def _parse_wrf_entry_time(entry: Dict[str, Any]) -> Optional[dt.datetime]:
    ts_num = entry.get("timeStamp")
    if isinstance(ts_num, (int, float)) and ts_num > 1_000_000_000:
        return dt.datetime.fromtimestamp(float(ts_num), tz=dt.timezone.utc)
    if isinstance(ts_num, str) and ts_num.strip().isdigit() and int(ts_num.strip()) > 1_000_000_000:
        return dt.datetime.fromtimestamp(float(ts_num.strip()), tz=dt.timezone.utc)
    raw_time = pick_first(entry, ("fecha", "momento", "fechaHora", "time", "timeStamp"))
    return parse_timestamp(raw_time)


def parse_dmc_wrf_payload(payload: Any) -> Dict[str, Any]:
    """Parser defensivo para el JSON WRF-DMC (getDatosModelo / Producto N° 18)."""
    empty = {
        "available": False,
        "times": [],
        "temperature_2m": [],
        "precipitation": [],
        "wind_speed_10m": [],
    }
    if not isinstance(payload, dict):
        return empty

    # 1. Estructura real de MeteoChile getDatosModelo: payload["elementos"] -> valorPronosticado
    elementos = payload.get("elementos")
    if isinstance(elementos, list) and elementos:
        merged: Dict[str, Dict[str, Optional[float]]] = {}
        cutoff_utc = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=2)

        for block in elementos:
            if not isinstance(block, dict):
                continue
            elem_meta = block.get("elemento")
            if not isinstance(elem_meta, dict):
                continue
            var_key = _classify_wrf_element(elem_meta)
            if var_key not in ("temperature_2m", "precipitation", "wind_speed_10m"):
                continue

            # Elegir la corrida pronosticada más reciente (ignorando "elemento" y observados)
            best_run_entries: List[Tuple[dt.datetime, Optional[float]]] = []
            best_max_ts: Optional[dt.datetime] = None

            for k, v in block.items():
                lk = str(k).lower()
                if lk == "elemento" or "observ" in lk:
                    continue
                if not isinstance(v, dict):
                    continue
                vp = v.get("valorPronosticado")
                if not isinstance(vp, list) or not vp:
                    continue

                run_entries: List[Tuple[dt.datetime, Optional[float]]] = []
                max_ts: Optional[dt.datetime] = None
                for entry in vp:
                    if not isinstance(entry, dict):
                        continue
                    ets = _parse_wrf_entry_time(entry)
                    if ets is None:
                        continue
                    val = parse_number(
                        pick_first(entry, ("valor", "value", "dato")),
                        allow_kt_to_kmh=(var_key == "wind_speed_10m"),
                    )
                    run_entries.append((ets, val))
                    if max_ts is None or ets > max_ts:
                        max_ts = ets

                if run_entries and (best_max_ts is None or (max_ts and max_ts > best_max_ts)):
                    best_max_ts = max_ts
                    best_run_entries = run_entries

            if not best_run_entries:
                continue

            # Filtrar desde hace 2 h si existen pasos vigentes; si la corrida es de prueba/histórica conservar todo
            future_entries = [(t, val) for t, val in best_run_entries if t >= cutoff_utc]
            chosen = future_entries if len(future_entries) >= 3 else best_run_entries

            for ets, val in chosen:
                iso_key = ets.strftime("%Y-%m-%dT%H:00")
                slot = merged.setdefault(iso_key, {})
                slot[var_key] = val

        if len(merged) >= 3:
            sorted_keys = sorted(merged.keys())[:72]
            return {
                "available": True,
                "times": sorted_keys,
                "temperature_2m": [merged[k].get("temperature_2m") for k in sorted_keys],
                "precipitation": [merged[k].get("precipitation") for k in sorted_keys],
                "wind_speed_10m": [merged[k].get("wind_speed_10m") for k in sorted_keys],
            }

    # 2. Respaldo para estructuras planas
    def _collect_series(obj: Any) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        if isinstance(obj, list):
            if obj and isinstance(obj[0], dict):
                results.extend(obj)
        elif isinstance(obj, dict):
            for k in ("gfs", "ecmwf", "wrf", "pronostico", "datosModelo", "datos", "series"):
                if k in obj:
                    results.extend(_collect_series(obj[k]))
        return results

    raw_items = _collect_series(payload)
    if not raw_items:
        return empty

    times: List[str] = []
    temps: List[Optional[float]] = []
    rains: List[Optional[float]] = []
    winds: List[Optional[float]] = []

    for item in raw_items:
        if not isinstance(item, dict):
            continue
        raw_time = pick_first(item, ("timeStamp", "momento", "fecha", "fechaHora", "time"))
        ts = parse_timestamp(raw_time)
        if ts is None:
            continue
        t_val = parse_number(pick_first(item, ("temperatura", "temp", "t2m", "valor")))
        p_val = parse_number(pick_first(item, ("precipitacion", "aguaCaida", "lluvia", "rain", "pp")))
        w_val = parse_number(
            pick_first(item, ("viento", "fuerzaDelViento", "velocidadViento", "wind")),
            allow_kt_to_kmh=True,
        )
        if t_val is None and p_val is None and w_val is None:
            continue
        times.append(ts.strftime("%Y-%m-%dT%H:%M"))
        temps.append(t_val)
        rains.append(p_val)
        winds.append(w_val)

    if len(times) < 3:
        return empty

    return {
        "available": True,
        "times": times[:72],
        "temperature_2m": temps[:72],
        "precipitation": rains[:72],
        "wind_speed_10m": winds[:72],
    }


def fetch_redmeteo_stations(api_url: str) -> Tuple[Dict[str, Dict[str, Any]], int, str]:
    if not api_url:
        return {}, 0, "RedMeteo no configurado (opcional)."
    payload, err, _ = fetch_json_safe(api_url, timeout=20, allow_dmc_ssl_fallback=False)
    if err or payload is None:
        return {}, 0, f"No se pudo consultar RedMeteo: {redact_secrets(err or 'sin datos')}"

    items: List[Dict[str, Any]] = []
    if isinstance(payload, list):
        items = [x for x in payload if isinstance(x, dict)]
    elif isinstance(payload, dict):
        for candidate in ("estaciones", "stations", "data", "datos", "observaciones"):
            if isinstance(payload.get(candidate), list):
                items = [x for x in payload[candidate] if isinstance(x, dict)]
                break
        if not items:
            # Soportar diccionario indexado por código de estación
            for code, meta in REDMETEO_TARGETS.items():
                if isinstance(payload.get(code), dict):
                    row = dict(payload[code])
                    row.setdefault("codigo", code)
                    items.append(row)

    out: Dict[str, Dict[str, Any]] = {}
    ok_count = 0
    for code, meta in REDMETEO_TARGETS.items():
        matched = None
        for row in items:
            row_code = str(
                pick_first(row, ("id_estacion", "codigo", "id", "station_id", "estacion", "code", "identificador")) or ""
            ).strip().upper()
            if row_code == code:
                matched = row
                break
        if not matched:
            out[code] = {**meta, "available": False, "error": "Estación no encontrada en respuesta"}
            continue

        ts = parse_timestamp(pick_first(matched, ("fecha_hora", "fecha", "timestamp", "momento", "updated_at", "ultima_lectura")))
        wind_ms = parse_number(pick_first(matched, ("velocidad_viento", "viento", "wind_speed", "wind")))
        gust_ms = parse_number(pick_first(matched, ("racha_viento", "gust", "rafaga")))
        wind_kmh = round(wind_ms * 3.6, 1) if wind_ms is not None else None
        gust_kmh = round(gust_ms * 3.6, 1) if gust_ms is not None else None
        rain_recent = parse_number(pick_first(matched, ("tasalluvia", "precipitacion", "lluvia_hora", "rain_rate", "rain")))
        rain_daily = parse_number(pick_first(matched, ("lluviadiaria", "lluvia_dia", "rain_daily", "agua_caida_24h", "lluvia_24h")))
        qc_val = matched.get("QC")

        out[code] = {
            **meta,
            "available": True,
            "observed_at_utc": ts.replace(microsecond=0).isoformat().replace("+00:00", "Z") if ts else None,
            "temp_c": parse_number(pick_first(matched, ("temperatura", "temp", "temp_c", "temperature"))),
            "humidity_pct": parse_number(pick_first(matched, ("humedad", "humidity", "hr"))),
            "wind_kmh": wind_kmh,
            "gust_kmh": gust_kmh,
            "wind_dir_deg": parse_number(pick_first(matched, ("direccion_viento", "wind_dir", "direccion"))),
            "pressure_hpa": parse_number(pick_first(matched, ("presion", "presion_absoluta", "pressure", "bar"))),
            "rain_recent_mm": rain_recent,
            "rain_24h_mm": rain_daily,
            "qc": qc_val,
        }
        ok_count += 1

    note = f"{ok_count}/{len(REDMETEO_TARGETS)} estaciones RedMeteo sincronizadas."
    return out, ok_count, note


def fetch_openmeteo_pucon() -> Optional[Dict[str, Any]]:
    params = urllib.parse.urlencode(
        {
            "latitude": f"{PUCON_LAT:.4f}",
            "longitude": f"{PUCON_LON:.4f}",
            "hourly": "temperature_2m,precipitation",
            "models": "ecmwf_ifs025,icon_global",
            "timezone": "UTC",
            "forecast_hours": "12",
        }
    )
    url = f"https://api.open-meteo.com/v1/forecast?{params}"
    payload, err, _ = fetch_json_safe(url, timeout=15, allow_dmc_ssl_fallback=False)
    if err or not isinstance(payload, dict):
        return None
    return payload


def compute_validation(
    stations: Dict[str, Dict[str, Any]], openmeteo_payload: Optional[Dict[str, Any]]
) -> Dict[str, Any]:
    pucon = stations.get("390056")
    if not pucon or not pucon.get("available"):
        return {
            "available": False,
            "observed_temp": None,
            "forecast_temp": None,
            "temp_bias": None,
            "observed_rain_6h": None,
            "forecast_rain_6h": None,
            "summary": "Sin observación reciente de Pucón Aeródromo (390056) para validar.",
        }

    obs_temp = pucon.get("temp_c")
    obs_rain_6h = pucon.get("rain_6h_mm")
    fc_temp: Optional[float] = None
    fc_rain_6h: Optional[float] = None

    if isinstance(openmeteo_payload, dict) and isinstance(openmeteo_payload.get("hourly"), dict):
        hourly = openmeteo_payload["hourly"]
        t_vals: List[float] = []
        r_vals: List[float] = []
        for model_id in ("ecmwf_ifs025", "icon_global"):
            t_arr = hourly.get(f"temperature_2m_{model_id}")
            if isinstance(t_arr, list) and t_arr and isinstance(t_arr[0], (int, float)):
                t_vals.append(float(t_arr[0]))
            p_arr = hourly.get(f"precipitation_{model_id}")
            if isinstance(p_arr, list) and p_arr:
                r_sum = sum(float(v) for v in p_arr[:6] if isinstance(v, (int, float)))
                r_vals.append(r_sum)
        if t_vals:
            fc_temp = round(sum(t_vals) / len(t_vals), 1)
        if r_vals:
            fc_rain_6h = round(sum(r_vals) / len(r_vals), 1)

    temp_bias: Optional[float] = None
    if obs_temp is not None and fc_temp is not None:
        temp_bias = round(obs_temp - fc_temp, 1)

    parts: List[str] = []
    if temp_bias is not None:
        sign = "+" if temp_bias > 0 else ""
        parts.append(
            f"Temperatura real {obs_temp:.1f} °C vs. ECMWF/ICON {fc_temp:.1f} °C ({sign}{temp_bias:.1f} °C)."
        )
    if obs_rain_6h is not None and fc_rain_6h is not None:
        parts.append(
            f"Lluvia observada últimas 6 h: {obs_rain_6h:.1f} mm vs. próximas 6 h estimadas: {fc_rain_6h:.1f} mm."
        )

    return {
        "available": temp_bias is not None or (obs_rain_6h is not None and fc_rain_6h is not None),
        "observed_temp": obs_temp,
        "forecast_temp": fc_temp,
        "temp_bias": temp_bias,
        "observed_rain_6h": obs_rain_6h,
        "forecast_rain_6h": fc_rain_6h,
        "summary": " ".join(parts) if parts else "Observación DMC disponible; comparativa parcial.",
    }


def is_raining(st: Optional[Dict[str, Any]]) -> bool:
    if not st or not st.get("available"):
        return False
    recent = st.get("rain_recent_mm")
    r3h = st.get("rain_3h_mm")
    if isinstance(recent, (int, float)) and recent > 0.1:
        return True
    if isinstance(r3h, (int, float)) and r3h >= 0.4:
        return True
    return False


def compute_basin_alert(stations: Dict[str, Dict[str, Any]], has_live_station: bool) -> Dict[str, Any]:
    if not has_live_station:
        return {
            "level": "none",
            "title": "Esperando sincronización DMC",
            "summary": "Configura DMC_USER y DMC_TOKEN en GitHub Secrets para activar las alertas con estaciones en tierra.",
            "source": "pending",
        }

    dmc_live = any(s and s.get("available") for c, s in stations.items() if c in DMC_STATIONS)
    rm_live = any(s and s.get("available") for c, s in stations.items() if c in REDMETEO_TARGETS)
    alert_source = "dmc+redmeteo" if (dmc_live and rm_live) else ("dmc" if dmc_live else "redmeteo")

    pucon_active = [stations.get(c) for c in ("390056", "390941") if is_raining(stations.get(c))]
    if pucon_active:
        names = ", ".join(s["name"] for s in pucon_active if s)
        return {
            "level": "active",
            "title": "Lluvia activa en Pucón",
            "summary": f"Precipitación registrada en {names}.",
            "source": alert_source,
        }

    upstream_codes = ("390028", "RMCL0186", "RMCL0168")
    upstream_rain = [stations.get(c) for c in upstream_codes if is_raining(stations.get(c))]
    if upstream_rain:
        names = ", ".join(s["name"] for s in upstream_rain if s)
        return {
            "level": "watch",
            "title": "Lluvia detectada aguas arriba",
            "summary": f"Se registra precipitación en {names}: posible aproximación hacia Pucón.",
            "source": alert_source,
        }

    east_st = stations.get("390046")
    if is_raining(east_st):
        return {
            "level": "watch",
            "title": "Precipitación en sector cordillerano",
            "summary": "Lluvia detectada en Pucón, Cordillera (444 m, hacia Curarrehue).",
            "source": alert_source,
        }

    return {
        "level": "none",
        "title": "Sin lluvia en estaciones de la cuenca",
        "summary": "No se detectan precipitaciones recientes en las estaciones activas monitoreadas.",
        "source": alert_source,
    }


def write_output(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    output_path = Path(os.environ.get("OUTPUT_PATH", "data/pucon-local.json"))
    dmc_user = os.environ.get("DMC_USER", "").strip()
    dmc_token = os.environ.get("DMC_TOKEN", "").strip()
    dmc_wrf_url = os.environ.get("DMC_WRF_URL", "").strip()
    redmeteo_url = os.environ.get("REDMETEO_API_URL", "").strip()

    stations: Dict[str, Dict[str, Any]] = {}
    dmc_configured = bool(dmc_user and dmc_token)
    dmc_ok_count = 0
    dmc_errors: List[str] = []
    ssl_relaxed_any = False

    if dmc_configured:
        qs = urllib.parse.urlencode({"usuario": dmc_user, "token": dmc_token})
        for code, meta in DMC_STATIONS.items():
            url = f"https://climatologia.meteochile.gob.cl/application/servicios/getDatosRecientesEma/{code}?{qs}"
            payload, err, ssl_relaxed = fetch_json_safe(url, timeout=30, allow_dmc_ssl_fallback=True)
            ssl_relaxed_any = ssl_relaxed_any or ssl_relaxed
            if err or payload is None:
                err_clean = redact_secrets(err or "respuesta vacía")
                dmc_errors.append(f"{code}: {err_clean}")
                stations[code] = {**meta, "available": False, "error": err_clean}
                continue
            parsed = parse_dmc_ema_payload(payload, meta)
            stations[code] = parsed
            if parsed.get("available"):
                dmc_ok_count += 1
            else:
                dmc_errors.append(f"{code}: {parsed.get('error', 'sin datos')}")
    else:
        for code, meta in DMC_STATIONS.items():
            stations[code] = {**meta, "available": False}

    # WRF-DMC (opcional)
    wrf_forecast: Dict[str, Any] = {
        "available": False,
        "times": [],
        "temperature_2m": [],
        "precipitation": [],
        "wind_speed_10m": [],
    }
    wrf_configured = bool(dmc_wrf_url or dmc_configured)
    wrf_note = "Pendiente de credenciales DMC."
    if wrf_configured:
        if dmc_wrf_url:
            target_wrf_url = dmc_wrf_url
        else:
            qs = urllib.parse.urlencode({"usuario": dmc_user, "token": dmc_token})
            target_wrf_url = f"https://climatologia.meteochile.gob.cl/application/serviciosb/getDatosModelo/390056?{qs}"
        wrf_payload, wrf_err, wrf_ssl = fetch_json_safe(target_wrf_url, timeout=30, allow_dmc_ssl_fallback=True)
        ssl_relaxed_any = ssl_relaxed_any or wrf_ssl
        if wrf_err or wrf_payload is None:
            wrf_note = f"WRF-DMC no disponible: {redact_secrets(wrf_err or 'sin datos')}"
        else:
            wrf_forecast = parse_dmc_wrf_payload(wrf_payload)
            wrf_keys = ", ".join(str(k) for k in list(wrf_payload.keys())[:8]) if isinstance(wrf_payload, dict) else type(wrf_payload).__name__
            wrf_note = (
                f"Serie WRF-DMC cargada ({len(wrf_forecast['times'])} pasos)."
                if wrf_forecast["available"]
                else redact_secrets(f"Respuesta WRF-DMC recibida pero sin series horarias reconocibles (keys=[{wrf_keys}]).")
            )

    # RedMeteo (opcional)
    rm_stations, rm_ok_count, rm_note = fetch_redmeteo_stations(redmeteo_url)
    for code, st in rm_stations.items():
        stations[code] = st
    if not redmeteo_url:
        for code, meta in REDMETEO_TARGETS.items():
            stations[code] = {**meta, "available": False}

    # Referencia Open-Meteo y validación cruzada
    openmeteo_payload = fetch_openmeteo_pucon() if dmc_ok_count > 0 else None
    validation = compute_validation(stations, openmeteo_payload)

    has_live_station = (dmc_ok_count + rm_ok_count) > 0
    if not dmc_configured and not redmeteo_url:
        overall_status = "awaiting_credentials"
        dmc_note = "Agrega DMC_USER y DMC_TOKEN en GitHub Secrets para sincronizar estaciones reales."
    elif dmc_ok_count == len(DMC_STATIONS):
        overall_status = "ok"
        dmc_note = f"{dmc_ok_count}/{len(DMC_STATIONS)} estaciones DMC en vivo."
    elif has_live_station:
        overall_status = "partial"
        dmc_note = f"{dmc_ok_count}/{len(DMC_STATIONS)} estaciones DMC disponibles."
    else:
        overall_status = "partial"
        dmc_note = "Credenciales configuradas, pero no se recibieron datos DMC en este ciclo."

    if ssl_relaxed_any:
        dmc_note += " (SSL alternativo usado por cadena de certificados MeteoChile)."

    result: Dict[str, Any] = {
        "schema_version": 1,
        "generated_at_utc": utc_now_iso(),
        "status": overall_status,
        "sources": {
            "dmc_ema": {
                "configured": dmc_configured,
                "ok_count": dmc_ok_count,
                "total": len(DMC_STATIONS),
                "note": dmc_note,
            },
            "dmc_wrf": {
                "configured": wrf_configured,
                "available": bool(wrf_forecast.get("available")),
                "note": wrf_note,
            },
            "redmeteo": {
                "configured": bool(redmeteo_url),
                "ok_count": rm_ok_count,
                "total": len(REDMETEO_TARGETS),
                "note": rm_note,
            },
        },
        "alert": compute_basin_alert(stations, has_live_station),
        "stations": stations,
        "wrf_forecast": wrf_forecast,
        "validation": validation,
    }

    write_output(output_path, result)
    print(f"[fetch_local_pucon] status={overall_status} dmc={dmc_ok_count}/{len(DMC_STATIONS)} wrf={wrf_forecast['available']} redmeteo={rm_ok_count}/{len(REDMETEO_TARGETS)}")
    if dmc_errors:
        print("[fetch_local_pucon] avisos DMC: " + " | ".join(redact_secrets(e) for e in dmc_errors))
    return 0


if __name__ == "__main__":
    sys.exit(main())
