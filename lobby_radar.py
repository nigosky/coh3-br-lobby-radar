#!/usr/bin/env python3
"""
Motor principal do projeto independente `nigosky/coh3-br-lobby-radar`.

Opera 100% autônomo (repositório próprio, estado JSON leve, Steam Web API com fallback XML público):
1. Limpa automaticamente avisos curtos (`active_alerts`) expirados (> `alert_cleanup_hours`, padrão 2h) ou
   duplicados, protegendo sempre as mensagens do Painel Vivo Fixo (`panel_message_ids`).
2. Monitora três categorias separadas no Radar de Lobby (em ordem vertical fixa):
   - **Veteranos (sempre no topo)**: todas as contas de `players_roster.json["veteranos"]` (sem filtro).
   - **Players Monitorados (no meio)**: todas as contas acompanhadas (`players_roster.json["monitorados"]`,
     incluindo emigrados, smurfs catalogados e contas em vigília prioritária como `Sgt.Yoda`), sem corte de 15 dias.
   - **Outros Brasileiros (sempre abaixo)**: catálogo automático de brasileiros ativos no CoH3 (≤15 dias)
     com vigília silenciosa permanente de TODOS os demais brasileiros inativos (CoH3 + legados CoH1/CoH2/grupos Steam BR)
     para reativação automática instantânea ao abrir o CoH3.
3. A cada ciclo de 5 minutos (com proteção anti-429 e limite de taxa):
   - Gera cards PNG horizontais grandes (1100px) e publica QUATRO mensagens distintas no Discord (Card Veteranos +
     Card Players Monitorados + Card Outros Brasileiros + listas verticais de links da Steam), apagando em seguida as
     mensagens anteriores.
4. Mantém no máximo 1 aviso curto vivo (atualizado via PATCH silencioso e removido ao encerrar movimento).
"""

from __future__ import annotations

import argparse
import inspect
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any

from alias_history import (
    DEFAULT_ALIAS_HISTORY_PATH,
    ingest_local_database,
    ingest_steam_presence,
    load_alias_history,
    promote_legacy_br_to_coh3,
    record_legacy_br_player,
    save_alias_history,
)
from discord_lobby import DiscordLobbyWebhookClient
from security import (
    atomic_write_text,
    configure_secure_logging,
    read_bounded_json_file,
    read_local_secret_webhook,
    redact_secrets,
    strip_unsafe_chars,
)
from steam_presence import (
    BRAZILIAN_COH_STEAM_GROUPS,
    CORE_BR_ROSTER,
    MANUAL_OTHER_BR_PLAYERS,
    MONITORED_BR_PLAYERS,
    OTHER_BR_ACTIVE_COH3_DAYS,
    OTHER_BR_DORMANT_RETENTION_DAYS,
    OUTROS_BR_EMIGRADOS,
    PROMINENCE_TIER_ORDER,
    STEAM_ID64_VALID_RE,
    RelicActivityClient,
    SteamPresenceClient,
    _merge_discovered_br_player,
    build_lobby_radar_snapshot,
    classify_other_br_prominence,
    compute_lobby_state_digest,
    extract_roster_id_sets,
    extract_smurf_owner_and_nick,
    get_manual_other_br_override,
    get_monitored_br_override,
    is_legacy_synthetic_alias_label,
    normalize_flag_country,
    resolve_nick_change_display,
    steam_presence_hides_coh3_game,
)
from foreign_br_verifier import (
    SUSPECTED_FOREIGN_BR_PATH,
    get_confirmed_foreign_removed_pids,
    get_confirmed_foreign_removed_steam_ids,
    get_verified_foreign_status_map,
    load_suspected_foreign_br_registry,
    prune_confirmed_foreign_from_community,
)

configure_secure_logging(level=logging.INFO, datefmt="%Y-%m-%d %H:%M:%S")
logger = logging.getLogger("coh3_br.lobby.main")

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_STATE_PATH = BASE_DIR / "state.json"
DEFAULT_COMMUNITY_CACHE_PATH = BASE_DIR / "br_community.json"

DEFAULT_ALERT_CLEANUP_HOURS = 2
DEFAULT_ALERT_COOLDOWN_MINUTES = 60
DEFAULT_ALERT_MIN_IN_COH3 = 2
ELO_CACHE_TTL_SEC = 6 * 3600
# 4m30s garante que o ciclo de 5 min (300s) nunca pule a atualização por 1-2s de jitter do relógio
PANEL_HEARTBEAT_REFRESH_SEC = 270
PANEL_LAYOUT_VERSION = 16
COMMUNITY_SCHEMA_VERSION = 3

COMMUNITY_DISCOVERY_TTL_SEC = 12 * 3600
STEAM_GROUP_SCAN_TTL_SEC = 24 * 3600
MANUAL_OTHER_BR_RECHECK_TTL_SEC = 6 * 3600
PASSIVE_ALIAS_HISTORY_TS_REFRESH_SEC = 24 * 3600
OTHER_BR_ACTIVE_MATCH_WINDOW_SEC = OTHER_BR_ACTIVE_COH3_DAYS * 86400  # 15 dias (janela de exibição no lobby)
OTHER_BR_INVISIBLE_MATCH_WINDOW_SEC = OTHER_BR_ACTIVE_COH3_DAYS * 86400
OTHER_BR_DORMANT_RETENTION_SEC = OTHER_BR_DORMANT_RETENTION_DAYS * 86400  # 0 = monitoramento silencioso permanente (sem expiração)
MAX_OTHER_BR_ACTIVE_PER_CYCLE = 220
MAX_OTHER_BR_ACTIVE_WEB_API = 2500
MAX_OTHER_BR_DORMANT_CACHE = 8000
MAX_OTHER_BR_DORMANT_WATCH_WEB_API = 8000
MAX_LEGACY_BR_WATCH_WEB_API = 4000
SILENT_DORMANT_PER_CYCLE_WEB_API = 300
SILENT_LEGACY_PER_CYCLE_WEB_API = 200
AVATAR_CACHE_TTL_SEC = 14 * 86400
MAX_AVATAR_CACHE_ENTRIES = 600
MAX_OTHER_BR_DORMANT_RELIC_RECHECK = 20
OTHER_BR_ROTATION_SLICE = 64
OTHER_BR_HOT_ONLINE_PIN_SEC = 90 * 60     # 90 min: fixa no ciclo de 5 min quem foi visto online há pouco
OTHER_BR_HOT_INGAME_PIN_SEC = 2 * 3600    # 2h: fixa quem foi visto jogando há pouco
OTHER_BR_HOT_MATCH_PIN_SEC = 3 * 3600     # 3h: fixa quem jogou partida CoH3 há pouco
MAX_OTHER_BR_RELIC_INVISIBLE_CHECK = 200
MAX_OTHER_BR_RECENT_HISTORY_CHECK = 25    # Consulta getRecentMatchHistoryByProfileId (Custom / vs IA) para online com jogos ocultos
MONITORED_HIST_CACHE_TTL_SEC = 24 * 3600  # Cache 24h de histórico completo (Custom / vs IA) para Monitorados sem ranqueada recente
MAX_MONITORED_STALE_HIST_CHECK = 12       # Máximo de consultas extras/ciclo para confirmar frequência de Monitorados sem ranqueada recente
RECENT_RELIC_WINDOW_MINUTES = 45
STEAM_INGAME_VISIBLE_TTL_SEC = 14 * 86400
STEAM_INGAME_VISIBLE_REFRESH_SEC = 6 * 3600
STEAM_GD_CACHE_TTL_SEC = 24 * 3600


MAX_STATE_JSON_BYTES = 2 * 1024 * 1024
MAX_COMMUNITY_CACHE_JSON_BYTES = 32 * 1024 * 1024


def load_state(state_path: Path = DEFAULT_STATE_PATH) -> dict[str, Any]:
    try:
        parsed = read_bounded_json_file(state_path, max_bytes=MAX_STATE_JSON_BYTES)
        return parsed if isinstance(parsed, dict) else {}
    except FileNotFoundError:
        return {}
    except Exception as exc:
        logger.warning("Ignorando state.json inválido ou bloqueado (%s): %s", state_path.name, redact_secrets(exc))
        return {}


def export_live_presence_json(
    output_path: Path,
    snapshot: dict[str, Any],
    now_ts: int,
) -> dict[str, Any]:
    """Exporta snapshot enxuto de presença BR ao vivo (CoH3, Steam e Invisíveis) para o portal."""
    buckets = (
        ("veterano", snapshot.get("veteranos") or {}),
        ("monitorado", snapshot.get("monitorados") or {}),
        ("br", snapshot.get("outros_brasileiros") or {}),
    )
    seen_pids: set[int] = set()
    seen_sids: set[str] = set()

    def _collect(bucket_key: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for group_label, bucket in buckets:
            for pl in list(bucket.get(bucket_key) or []):
                if not isinstance(pl, dict):
                    continue
                pid = int(pl.get("profile_id", 0) or 0)
                sid = str(pl.get("steam_id") or "").replace("/steam/", "").strip()
                if pid > 0 and pid in seen_pids:
                    continue
                if sid and sid in seen_sids:
                    continue
                if pid > 0:
                    seen_pids.add(pid)
                if sid:
                    seen_sids.add(sid)
                alias = str(pl.get("alias") or pl.get("steam_alias") or "").strip()[:60]
                if not alias:
                    continue
                rec: dict[str, Any] = {
                    "profile_id": pid,
                    "steam_id": sid if STEAM_ID64_VALID_RE.fullmatch(sid) else "",
                    "alias": alias,
                    "group": group_label,
                    "elo": int(pl.get("max_elo", 0) or 0),
                }
                av = str(pl.get("avatar_url") or "").strip()
                if av.startswith("https://") and len(av) <= 256:
                    rec["avatar_url"] = av
                other_game = str(pl.get("other_game") or "").strip()[:60]
                if other_game:
                    rec["other_game"] = other_game
                if pl.get("in_coh3_via_relic"):
                    rec["via_relic"] = True
                age_m = pl.get("recent_age_min")
                if age_m is None:
                    age_m = pl.get("age_minutes")
                if isinstance(age_m, (int, float)) and age_m >= 0:
                    rec["age_min"] = int(age_m)
                out.append(rec)
        # Veteranos primeiro, depois maior ELO
        group_rank = {"veterano": 0, "monitorado": 1, "br": 2}
        out.sort(key=lambda r: (group_rank.get(str(r.get("group")), 2), -int(r.get("elo", 0) or 0), str(r.get("alias", "")).lower()))
        return out[:80]

    in_coh3 = _collect("in_coh3")
    online_steam = _collect("online_steam")
    invisible_recent = _collect("recent_relic")

    payload = {
        "updated_at": int(now_ts),
        "counts": {
            "in_coh3": len(in_coh3),
            "online_steam": len(online_steam),
            "invisible_recent": len(invisible_recent),
        },
        "in_coh3": in_coh3,
        "online_steam": online_steam,
        "invisible_recent": invisible_recent,
    }
    serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
    atomic_write_text(output_path, serialized)
    return payload


def save_state(state_path: Path, state: dict[str, Any]) -> None:
    serialized = json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    atomic_write_text(state_path, serialized)


def load_community_cache(cache_path: Path = DEFAULT_COMMUNITY_CACHE_PATH) -> dict[str, Any]:
    empty = {"schema_version": 0, "updated_at": 0, "source": "", "players": {}, "dormant_players": {}}
    try:
        parsed = read_bounded_json_file(cache_path, max_bytes=MAX_COMMUNITY_CACHE_JSON_BYTES)
        if isinstance(parsed, dict) and isinstance(parsed.get("players"), dict):
            if not isinstance(parsed.get("dormant_players"), dict):
                parsed["dormant_players"] = {}
            return parsed
    except FileNotFoundError:
        return empty
    except Exception as exc:
        logger.warning("Ignorando cache comunitário inválido ou bloqueado (%s): %s", cache_path.name, redact_secrets(exc))
    return empty


def save_community_cache(cache_path: Path, cache: dict[str, Any]) -> None:
    serialized = json.dumps(cache, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    atomic_write_text(cache_path, serialized)


def _extract_panel_message_ids(state: dict[str, Any]) -> list[str]:
    raw_candidates: list[Any] = []
    stored_list = state.get("panel_message_ids")
    if isinstance(stored_list, list):
        raw_candidates.extend(stored_list)
    raw_candidates.append(state.get("panel_message_id"))
    raw_candidates.append(state.get("panel_monitorados_message_id"))
    raw_candidates.append(state.get("panel_outros_message_id"))
    raw_candidates.append(state.get("panel_links_message_id"))
    deduped: list[str] = []
    for item in raw_candidates:
        cid = str(item or "").strip()
        if cid and cid not in deduped:
            deduped.append(cid)
    return deduped


def resolve_lobby_webhook_url(base_dir: Path = BASE_DIR) -> str:
    for env_key in ("DISCORD_LOBBY_WEBHOOK_URL", "DISCORD_WEBHOOK_URL"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    for file_key in ("DISCORD_LOBBY_WEBHOOK_URL", "DISCORD_WEBHOOK_URL"):
        val = read_local_secret_webhook(base_dir, file_key)
        if val:
            return val
    return ""


def _compute_fast_steam_signature(presence_map: dict[str, dict[str, Any]]) -> str:
    in_coh3 = sorted(
        (sid, bool(p.get("is_away")), bool(p.get("is_snooze")), bool(p.get("is_busy")), str(p.get("steam_alias") or ""))
        for sid, p in presence_map.items()
        if p.get("is_in_coh3")
    )
    online = sorted(
        (
            sid,
            str(p.get("other_game") or ""),
            bool(p.get("is_away")),
            bool(p.get("is_snooze")),
            bool(p.get("is_busy")),
            str(p.get("steam_alias") or ""),
        )
        for sid, p in presence_map.items()
        if p.get("is_online_steam") and not p.get("is_in_coh3")
    )
    return repr((in_coh3, online))


def _resolve_veteranos_roster(
    state: dict[str, Any],
    relic_client: Any,
) -> tuple[list[dict[str, Any]], bool]:
    """Enriquece os Veteranos com SteamID64 resolvido automaticamente pela Relic API quando ausente."""
    steam_cache: dict[str, str] = {
        str(k): str(v).strip()
        for k, v in (state.get("veteranos_steam_cache") or {}).items()
        if str(k).isdigit() and STEAM_ID64_VALID_RE.fullmatch(str(v or "").strip())
    }
    roster: list[dict[str, Any]] = []
    missing_pids: list[int] = []

    for row in CORE_BR_ROSTER:
        copy_row = dict(row)
        pid = int(copy_row.get("profile_id", 0) or 0)
        sid = str(copy_row.get("steam_id") or "").replace("/steam/", "").strip()
        if not STEAM_ID64_VALID_RE.fullmatch(sid):
            sid = steam_cache.get(str(pid), "")
            if sid:
                copy_row["steam_id"] = sid
            elif pid > 0:
                missing_pids.append(pid)
        roster.append(copy_row)

    dirty = False
    if missing_pids and hasattr(relic_client, "fetch_profile_stats_batch"):
        try:
            stats = relic_client.fetch_profile_stats_batch(missing_pids, pace_delay_sec=0.15)
            for row in roster:
                pid = int(row.get("profile_id", 0) or 0)
                if pid in stats and not row.get("steam_id"):
                    resolved_sid = str(stats[pid].get("steam_id") or "").strip()
                    if STEAM_ID64_VALID_RE.fullmatch(resolved_sid):
                        row["steam_id"] = resolved_sid
                        steam_cache[str(pid)] = resolved_sid
                        dirty = True
        except Exception as exc:
            logger.debug("Falha transitória ao resolver SteamID64 de Veteranos: %s", redact_secrets(exc))

    if dirty:
        state["veteranos_steam_cache"] = steam_cache
    return roster, dirty


def _resolve_monitorados_roster(
    state: dict[str, Any],
    relic_client: Any,
    *,
    vet_pids: set[int] | frozenset[int] = frozenset(),
    vet_sids: set[str] | frozenset[str] = frozenset(),
) -> tuple[list[dict[str, Any]], bool]:
    """Enriquece os Players Monitorados (`MONITORED_BR_PLAYERS`) com SteamID64 via Relic API quando ausente."""
    steam_cache: dict[str, str] = {
        str(k): str(v).strip()
        for k, v in (state.get("monitorados_steam_cache") or {}).items()
        if str(k).isdigit() and STEAM_ID64_VALID_RE.fullmatch(str(v or "").strip())
    }
    roster: list[dict[str, Any]] = []
    missing_pids: list[int] = []

    for row in MONITORED_BR_PLAYERS:
        copy_row = dict(row)
        pid = int(copy_row.get("profile_id", 0) or 0)
        sid = str(copy_row.get("steam_id") or "").replace("/steam/", "").strip()
        if pid <= 0 or pid in vet_pids or (sid and sid in vet_sids):
            continue
        if not STEAM_ID64_VALID_RE.fullmatch(sid):
            sid = steam_cache.get(str(pid), "")
            if sid:
                copy_row["steam_id"] = sid
            elif pid > 0:
                missing_pids.append(pid)
        roster.append(copy_row)

    dirty = False
    if missing_pids and hasattr(relic_client, "fetch_profile_stats_batch"):
        try:
            stats = relic_client.fetch_profile_stats_batch(missing_pids, pace_delay_sec=0.15)
            for row in roster:
                pid = int(row.get("profile_id", 0) or 0)
                if pid in stats and not row.get("steam_id"):
                    resolved_sid = str(stats[pid].get("steam_id") or "").strip()
                    if STEAM_ID64_VALID_RE.fullmatch(resolved_sid) and resolved_sid not in vet_sids:
                        row["steam_id"] = resolved_sid
                        steam_cache[str(pid)] = resolved_sid
                        dirty = True
        except Exception as exc:
            logger.debug("Falha transitória ao resolver SteamID64 de Players Monitorados: %s", redact_secrets(exc))

    if dirty:
        state["monitorados_steam_cache"] = steam_cache
    return roster, dirty


def _build_veteranos_privacy_diagnostics(
    vet_roster: list[dict[str, Any]],
    vet_presence_map: dict[str, dict[str, Any]],
    vet_latest_matches: dict[int, dict[str, Any]],
    *,
    now: int,
    known_ingame_visible_sids: set[str] | frozenset[str] | None = None,
    known_ingame_visible_webapi_sids: set[str] | frozenset[str] | None = None,
) -> dict[str, str]:
    """
    Classifica a visibilidade Steam de cada conta dos Veteranos (`public`, `private`, `friendsonly`,
    `public_games_hidden`, `not_found`, etc.) para diagnóstico transparente de quem não aparece no radar.
    """
    diag: dict[str, str] = {}
    two_weeks_sec = 14 * 86400
    for row in vet_roster:
        pid = int(row.get("profile_id", 0) or 0)
        sid = str(row.get("steam_id") or "").replace("/steam/", "").strip()
        if pid <= 0:
            continue
        if not sid:
            diag[str(pid)] = "no_steam_id"
            continue
        pres = vet_presence_map.get(sid)
        if not isinstance(pres, dict):
            diag[str(pid)] = "unchecked"
            continue
        priv = str(pres.get("privacy_state") or "unknown").strip().lower()
        vis = str(pres.get("visibility_state") or "").strip()
        if priv in ("private", "friendsonly", "usersonly"):
            diag[str(pid)] = priv
        elif priv == "public" and vis not in ("", "3"):
            diag[str(pid)] = "private"
        elif priv == "public":
            last_m = vet_latest_matches.get(pid) or {}
            last_ct = int(last_m.get("completion_time", 0) or 0)
            played_last_14d = last_ct > 0 and (now - last_ct) <= two_weeks_sec
            if (
                steam_presence_hides_coh3_game(
                    pres,
                    known_ingame_visible_sids=known_ingame_visible_sids,
                    known_ingame_visible_webapi_sids=known_ingame_visible_webapi_sids,
                )
                and played_last_14d
                and (not pres.get("is_in_coh3"))
            ):
                diag[str(pid)] = "public_games_hidden"
            else:
                diag[str(pid)] = "public"
        else:
            diag[str(pid)] = priv
    return diag


def _record_community_alias_update(rec: dict[str, Any], incoming_alias: str, *, pid: int) -> bool:
    """
    Preserva o nick anterior em `rec['alias']` e registra eventual novo nick em `rec['current_alias']`,
    respeitando `known_aliases`, `pin_alias`, `smurf_of` de `MANUAL_OTHER_BR_PLAYERS` e ignorando
    rótulos legados sintéticos (`(Principal)`, `(Smurf 1)`, `(Smurf 2)`).
    """
    al = strip_unsafe_chars(incoming_alias)[:48]
    if not al or al.startswith("Jogador "):
        return False
    changed = False
    manual_ov = get_manual_other_br_override(pid)
    known_cf: set[str] = set()
    pin_alias = False
    smurf_of = ""
    if manual_ov:
        pin_alias = bool(manual_ov.get("pin_alias"))
        smurf_of = strip_unsafe_chars(manual_ov.get("smurf_of") or "")[:40]
        ov_known = [strip_unsafe_chars(k)[:48] for k in (manual_ov.get("known_aliases") or []) if strip_unsafe_chars(k)]
        known_cf = {k.casefold() for k in ov_known}
        ov_alias = strip_unsafe_chars(manual_ov.get("original_alias") or "")[:48]
        cur_rec_alias = str(rec.get("alias") or "")
        if (
            ov_alias
            and (pin_alias or smurf_of or ov_known or is_legacy_synthetic_alias_label(cur_rec_alias))
            and cur_rec_alias != ov_alias
        ):
            rec["alias"] = ov_alias
            changed = True

    if is_legacy_synthetic_alias_label(al):
        if is_legacy_synthetic_alias_label(str(rec.get("current_alias") or "")):
            rec.pop("current_alias", None)
            changed = True
        return changed

    base_alias = str(rec.get("alias") or "").strip()
    if not base_alias or base_alias.startswith("Jogador "):
        rec["alias"] = al
        if rec.pop("current_alias", None) is not None:
            changed = True
        return True

    if smurf_of:
        outer_base, _ = extract_smurf_owner_and_nick(base_alias, smurf_of=smurf_of)
        al_outer, _ = extract_smurf_owner_and_nick(al)
        al_clean = (al_outer or al).strip()
        if not al_clean or al_clean.casefold() in (base_alias.casefold(), outer_base.casefold()):
            if rec.pop("current_alias", None) is not None:
                changed = True
            return changed
        if rec.get("current_alias") != al_clean:
            rec["current_alias"] = al_clean
            changed = True
        return changed

    if pin_alias or al.casefold() == base_alias.casefold() or al.casefold() in known_cf:
        if rec.pop("current_alias", None) is not None:
            changed = True
        return changed

    if rec.get("current_alias") != al:
        rec["current_alias"] = al
        changed = True
    return changed


def _merge_player_into_community(
    players_dict: dict[str, dict[str, Any]],
    entry: dict[str, Any],
    *,
    vet_pids: set[int],
    vet_sids: set[str],
    min_last_match_date: int = 0,
    replace_matches: bool = False,
) -> bool:
    pid = int(entry.get("profile_id", 0) or 0)
    sid = str(entry.get("steam_id") or "").replace("/steam/", "").strip()
    if pid <= 0 or pid in vet_pids or not STEAM_ID64_VALID_RE.fullmatch(sid) or sid in vet_sids:
        return False

    key = str(pid)
    alias = strip_unsafe_chars(entry.get("alias") or "")[:48] or f"Jogador {pid}"
    cur_alias = strip_unsafe_chars(entry.get("current_alias") or "")[:48]
    max_elo = max(0, int(entry.get("max_elo", 0) or 0))
    last_md = max(0, int(entry.get("last_match_date", 0) or 0))
    total_matches = max(0, int(entry.get("total_matches", 0) or 0))
    prev = players_dict.get(key)
    effective_lmd = max(last_md, int(prev.get("last_match_date", 0) or 0)) if prev is not None else last_md
    if min_last_match_date > 0 and effective_lmd < min_last_match_date:
        return False

    br_source = strip_unsafe_chars(entry.get("br_source") or "")[:32]
    last_seen_ig = max(0, int(entry.get("last_seen_ingame_ts", 0) or 0))
    flag_ctry = normalize_flag_country(entry.get("flag_country"))

    manual_ov = get_manual_other_br_override(pid)
    if manual_ov:
        ov_alias = strip_unsafe_chars(manual_ov.get("original_alias") or "")[:48]
        ov_known = manual_ov.get("known_aliases") or []
        ov_smurf = strip_unsafe_chars(manual_ov.get("smurf_of") or "")[:40]
        if ov_alias and (
            manual_ov.get("pin_alias") or ov_smurf or ov_known or is_legacy_synthetic_alias_label(alias)
        ):
            if alias.casefold() != ov_alias.casefold() and not cur_alias and not is_legacy_synthetic_alias_label(alias):
                cur_alias = alias
            alias = ov_alias

    if prev is None:
        rec: dict[str, Any] = {
            "profile_id": pid,
            "steam_id": sid,
            "alias": alias,
            "max_elo": max_elo,
            "last_match_date": last_md,
            "total_matches": total_matches,
            "last_seen_online_ts": max(0, int(entry.get("last_seen_online_ts", 0) or 0)),
        }
        if cur_alias:
            _record_community_alias_update(rec, cur_alias, pid=pid)
        if br_source:
            rec["br_source"] = br_source
        if last_seen_ig > 0:
            rec["last_seen_ingame_ts"] = last_seen_ig
        if flag_ctry and flag_ctry != "br":
            rec["flag_country"] = flag_ctry
        players_dict[key] = rec
        return True

    changed = False
    if sid != prev.get("steam_id"):
        prev["steam_id"] = sid
        changed = True
    if _record_community_alias_update(prev, alias, pid=pid):
        changed = True
    if cur_alias and _record_community_alias_update(prev, cur_alias, pid=pid):
        changed = True
    if max_elo > int(prev.get("max_elo", 0) or 0):
        prev["max_elo"] = max_elo
        changed = True
    if last_md > int(prev.get("last_match_date", 0) or 0):
        prev["last_match_date"] = last_md
        changed = True
    prev_matches = max(0, int(prev.get("total_matches", 0) or 0))
    if replace_matches and total_matches > 0:
        if total_matches != prev_matches:
            prev["total_matches"] = total_matches
            changed = True
    elif total_matches > prev_matches:
        prev["total_matches"] = total_matches
        changed = True
    prev_src = str(prev.get("br_source") or "").strip()
    if br_source and (not prev_src or prev_src == "existing_cache"):
        prev["br_source"] = br_source
        changed = True
    if last_seen_ig > int(prev.get("last_seen_ingame_ts", 0) or 0):
        prev["last_seen_ingame_ts"] = last_seen_ig
        changed = True
    if flag_ctry and flag_ctry != "br" and prev.get("flag_country") != flag_ctry:
        prev["flag_country"] = flag_ctry
        changed = True
    return changed


def _trim_dormant_players_dict(
    dormant_players: dict[str, dict[str, Any]],
    *,
    max_entries: int = MAX_OTHER_BR_DORMANT_CACHE,
) -> bool:
    """Mantém o cache silencioso de inativos (sem corte de 90d) limitado ao teto de memória seguro."""
    cap = max(1, int(max_entries))
    if len(dormant_players) <= cap:
        return False
    ranked_keys = sorted(
        dormant_players.keys(),
        key=lambda k: (
            -int((dormant_players.get(k) or {}).get("last_match_date", 0) or 0),
            -int((dormant_players.get(k) or {}).get("max_elo", 0) or 0),
            k,
        ),
    )
    for k in ranked_keys[cap:]:
        del dormant_players[k]
    return True


def _select_other_br_candidates(
    community_players: dict[str, dict[str, Any]],
    *,
    now: int,
    rotation_offset: int,
    max_per_cycle: int = MAX_OTHER_BR_ACTIVE_PER_CYCLE,
) -> tuple[list[dict[str, Any]], int]:
    """
    Seleciona EXCLUSIVAMENTE 'Outros Brasileiros' ATIVOS no CoH3 (partida nos últimos 15 dias):
    - Inativos (> 15 dias sem partida no CoH3 ou sem histórico) jamais são exibidos como apenas online na Steam;
      ficam no cache silencioso (`dormant_players`) e são reativados automaticamente ao voltar ao CoH3.
    - Jogadores vistos online/em jogo/com partida há pouco (independente do ELO!) são FIXADOS em TODOS
      os ciclos de 5 min para não desaparecerem na fila de rotação.
    - As demais vagas até `max_per_cycle` (220 no modo XML; até 1500 com Steam Web API) são preenchidas
      pelos de maior evidência (ELO alto + atividade no CoH3), e o excedente rotaciona em fatias de 64.
    """
    active_cutoff = now - OTHER_BR_ACTIVE_MATCH_WINDOW_SEC
    active_rows = [
        row
        for row in community_players.values()
        if isinstance(row, dict)
        and int(row.get("profile_id", 0) or 0) > 0
        and STEAM_ID64_VALID_RE.fullmatch(str(row.get("steam_id") or "").strip())
        and int(row.get("last_match_date", 0) or 0) >= active_cutoff
    ]
    if not active_rows:
        return [], 0

    def _candidate_sort_key(r: dict[str, Any]) -> tuple[int, int, int, int, int]:
        lmd = int(r.get("last_match_date", 0) or 0)
        elo = int(r.get("max_elo", 0) or 0)
        matches = int(r.get("total_matches", 0) or 0)
        age_hours = max(0, (now - lmd) // 3600) if lmd > 0 else 720
        tier, score = classify_other_br_prominence(elo, age_hours, total_matches=matches)
        return (
            PROMINENCE_TIER_ORDER.get(tier, 1),
            -score,
            -elo,
            -lmd,
            int(r["profile_id"]),
        )

    hot_online_cutoff = now - OTHER_BR_HOT_ONLINE_PIN_SEC
    hot_ingame_cutoff = now - OTHER_BR_HOT_INGAME_PIN_SEC
    hot_match_cutoff = now - OTHER_BR_HOT_MATCH_PIN_SEC

    def _is_hot_player(r: dict[str, Any]) -> bool:
        return (
            int(r.get("last_seen_online_ts", 0) or 0) >= hot_online_cutoff
            or int(r.get("last_seen_ingame_ts", 0) or 0) >= hot_ingame_cutoff
            or int(r.get("last_match_date", 0) or 0) >= hot_match_cutoff
        )

    active_rows.sort(key=_candidate_sort_key)
    hot_rows = [r for r in active_rows if _is_hot_player(r)]
    regular_rows = [r for r in active_rows if not _is_hot_player(r)]
    prioritized_rows = hot_rows + regular_rows

    cap = max(1, int(max_per_cycle))
    selected = prioritized_rows[:cap]
    overflow_active = prioritized_rows[cap:]

    next_offset = 0
    if overflow_active:
        n_over = len(overflow_active)
        start = max(0, int(rotation_offset)) % n_over
        slice_size = min(OTHER_BR_ROTATION_SLICE, n_over)
        for i in range(slice_size):
            selected.append(overflow_active[(start + i) % n_over])
        next_offset = (start + slice_size) % n_over

    return selected, next_offset


def _call_batch_presence(
    p_client: Any,
    steam_ids: list[str],
    *,
    max_workers: int,
    pace_delay_sec: float = 0.0,
    stop_on_rate_limit: bool = False,
    require_xml_details: bool = False,
    skip_xml_enrich_sids: set[str] | frozenset[str] | None = None,
    enrich_free_online_xml: bool | None = None,
    chunk_pace_sec: float | None = None,
    max_429_retries: int | None = None,
    allow_xml_fallback: bool | None = None,
) -> dict[str, dict[str, Any]]:
    fn = p_client.fetch_batch_presence
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        params = {}
    kwargs: dict[str, Any] = {}
    if "max_workers" in params:
        kwargs["max_workers"] = max_workers
    if "pace_delay_sec" in params:
        kwargs["pace_delay_sec"] = pace_delay_sec
    if "stop_on_rate_limit" in params:
        kwargs["stop_on_rate_limit"] = stop_on_rate_limit
    if "require_xml_details" in params:
        kwargs["require_xml_details"] = require_xml_details
    if "skip_xml_enrich_sids" in params and skip_xml_enrich_sids is not None:
        kwargs["skip_xml_enrich_sids"] = skip_xml_enrich_sids
    if "enrich_free_online_xml" in params and enrich_free_online_xml is not None:
        kwargs["enrich_free_online_xml"] = enrich_free_online_xml
    if "chunk_pace_sec" in params and chunk_pace_sec is not None:
        kwargs["chunk_pace_sec"] = chunk_pace_sec
    if "max_429_retries" in params and max_429_retries is not None:
        kwargs["max_429_retries"] = max_429_retries
    if "allow_xml_fallback" in params and allow_xml_fallback is not None:
        kwargs["allow_xml_fallback"] = allow_xml_fallback
    return fn(steam_ids, **kwargs)


def _call_latest_matches_batch(
    r_client: Any,
    profile_ids: list[int],
    *,
    max_workers: int = 3,
) -> dict[int, dict[str, Any]]:
    fn = getattr(r_client, "fetch_latest_matches_batch", None)
    if fn is None or not profile_ids:
        return {}
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        params = {}
    kwargs: dict[str, Any] = {}
    if "max_workers" in params:
        kwargs["max_workers"] = max_workers
    raw = fn(profile_ids, **kwargs)
    if not isinstance(raw, dict):
        return {}
    return {int(pid): m for pid, m in raw.items() if isinstance(m, dict)}


def resolve_manual_other_br_entries(
    r_client: Any,
    manual_players: list[dict[str, Any]],
    *,
    vet_pids: set[int],
    vet_sids: set[str],
) -> dict[int, dict[str, Any]]:
    """
    Resolve via Relic API (`getPersonalStat` + `getRecentMatchHistoryByProfileId`) os brasileiros
    confirmados cadastrados manualmente em `MANUAL_OTHER_BR_PLAYERS` (ex.: brasileiros residentes
    nos EUA/Europa cuja bandeira na Relic/Steam não é `br`, ou apelidos canônicos como `Golden Cobra`).
    """
    targets: dict[int, dict[str, Any]] = {}
    for row in manual_players:
        pid = int(row.get("profile_id", 0) or 0)
        sid = str(row.get("steam_id") or "").replace("/steam/", "").strip()
        if pid <= 0 or pid in vet_pids or (sid and sid in vet_sids):
            continue
        targets[pid] = {
            "profile_id": pid,
            "steam_id": sid if STEAM_ID64_VALID_RE.fullmatch(sid) else "",
            "alias": str(row.get("original_alias") or row.get("alias") or "").strip(),
            "flag_country": normalize_flag_country(row.get("flag_country") or row.get("country")),
            "known_aliases": [strip_unsafe_chars(k)[:48] for k in (row.get("known_aliases") or []) if strip_unsafe_chars(k)],
            "pin_alias": bool(row.get("pin_alias")),
            "smurf_of": strip_unsafe_chars(row.get("smurf_of") or "")[:40],
        }
    if not targets:
        return {}

    target_pids = list(targets.keys())
    stats_map: dict[int, dict[str, Any]] = {}
    if hasattr(r_client, "fetch_profile_stats_batch"):
        try:
            raw_stats = r_client.fetch_profile_stats_batch(target_pids, pace_delay_sec=0.15)
            if isinstance(raw_stats, dict):
                stats_map = {int(k): v for k, v in raw_stats.items() if isinstance(v, dict)}
        except Exception as exc:
            logger.debug("Falha transitória ao resolver MANUAL_OTHER_BR_PLAYERS (stats): %s", redact_secrets(exc))

    valid_resolved_pids: list[int] = []
    for pid, base in targets.items():
        st = stats_map.get(pid) or {}
        sid = str(st.get("steam_id") or base["steam_id"] or "").replace("/steam/", "").strip()
        if STEAM_ID64_VALID_RE.fullmatch(sid) and sid not in vet_sids:
            valid_resolved_pids.append(pid)

    latest_map: dict[int, dict[str, Any]] = {}
    if valid_resolved_pids:
        try:
            latest_map = _call_latest_matches_batch(r_client, valid_resolved_pids, max_workers=2)
        except Exception as exc:
            logger.debug("Falha transitória ao resolver MANUAL_OTHER_BR_PLAYERS (matches): %s", redact_secrets(exc))

    resolved: dict[int, dict[str, Any]] = {}
    for pid in valid_resolved_pids:
        base = targets[pid]
        st = stats_map.get(pid) or {}
        lm = latest_map.get(pid) or {}
        sid = str(st.get("steam_id") or base["steam_id"] or "").replace("/steam/", "").strip()
        live_relic_alias = str(st.get("alias") or "").strip()
        alias = base["alias"] or live_relic_alias or f"Jogador {pid}"
        _, nick_changed, new_live = resolve_nick_change_display(
            alias,
            live_relic_alias,
            base["known_aliases"],
            pin_alias=base["pin_alias"],
            smurf_of=base["smurf_of"] or None,
        )
        cur_alias = new_live if nick_changed else ""
        max_elo = max(0, int(st.get("max_elo", 0) or 0))
        total_matches = max(0, int(st.get("total_matches", 0) or 0))
        lmd = max(
            int(st.get("last_match_date", 0) or 0),
            int(lm.get("completion_time", 0) or 0),
        )
        entry_out: dict[str, Any] = {
            "profile_id": pid,
            "steam_id": sid,
            "alias": alias,
            "max_elo": max_elo,
            "last_match_date": lmd,
            "total_matches": total_matches,
            "br_source": "manual_other_br",
        }
        if cur_alias:
            entry_out["current_alias"] = cur_alias
        if base.get("flag_country") and base["flag_country"] != "br":
            entry_out["flag_country"] = base["flag_country"]
        resolved[pid] = entry_out
    return resolved


def run_lobby_radar_sync(
    state_path: Path = DEFAULT_STATE_PATH,
    community_cache_path: Path | None = None,
    alias_history_path: Path | None = None,
    webhook_url: str | None = None,
    presence_client: SteamPresenceClient | None = None,
    relic_client: RelicActivityClient | None = None,
    discord_client: DiscordLobbyWebhookClient | None = None,
    force: bool = False,
    verify_webhook: bool = False,
    alert_cleanup_hours: int = DEFAULT_ALERT_CLEANUP_HOURS,
    alert_cooldown_minutes: int = DEFAULT_ALERT_COOLDOWN_MINUTES,
    alert_min_in_coh3: int = DEFAULT_ALERT_MIN_IN_COH3,
    now_ts: int | None = None,
) -> dict[str, Any]:
    now = int(now_ts) if now_ts is not None else int(time.time())
    state = load_state(state_path)
    state_dirty = False
    comm_path = community_cache_path if community_cache_path is not None else (state_path.parent / DEFAULT_COMMUNITY_CACHE_PATH.name)
    hist_path = alias_history_path if alias_history_path is not None else (state_path.parent / DEFAULT_ALIAS_HISTORY_PATH.name)

    effective_wh = webhook_url if webhook_url is not None else resolve_lobby_webhook_url(state_path.parent)
    discord = discord_client if discord_client is not None else DiscordLobbyWebhookClient(webhook_url=effective_wh)

    summary = {
        "configured": discord.is_configured,
        "panel_updated": False,
        "alert_sent": False,
        "alerts_pruned": 0,
        "in_coh3": 0,
        "online_steam": 0,
        "recent_relic": 0,
        "monitorados_in_coh3": 0,
        "monitorados_online_steam": 0,
        "monitorados_recent_relic": 0,
        "monitorados_total": 0,
        "other_br_in_coh3": 0,
        "other_br_online_steam": 0,
        "other_br_recent_relic": 0,
        "other_br_catalog_total": 0,
    }

    if not discord.is_configured:
        logger.warning(
            "[RADAR LOBBY] Secret DISCORD_LOBBY_WEBHOOK_URL ainda não configurado neste repositório; aguardando configuração."
        )
        return summary

    if verify_webhook:
        info = discord.verify_webhook()
        logger.info(
            "[RADAR LOBBY] Webhook verificado e ativo: '%s' (canal #%s).",
            info.get("name") or "Lobby",
            info.get("channel_id") or "N/D",
        )

    panel_ids = _extract_panel_message_ids(state)
    has_complete_panel_pair = (
        len(panel_ids) >= 4
        and bool(str(state.get("panel_monitorados_message_id") or "").strip())
        and bool(str(state.get("panel_outros_message_id") or "").strip())
        and bool(str(state.get("panel_links_message_id") or "").strip())
        and int(state.get("layout_version", 0) or 0) >= PANEL_LAYOUT_VERSION
    )

    # 1. Limpeza automática de avisos curtos expirados (> 2h), protegendo sempre as mensagens do Painel Vivo Fixo
    active_alerts: list[dict[str, Any]] = list(state.get("active_alerts") or [])
    remaining_alerts: list[dict[str, Any]] = []
    max_age_sec = max(1, int(alert_cleanup_hours)) * 3600

    for item in active_alerts:
        mid = str(item.get("message_id") or "").strip()
        sent_at = int(item.get("sent_at", 0) or 0)
        if not mid:
            state_dirty = True
            continue
        if (now - sent_at) >= max_age_sec:
            try:
                if discord.delete_message(mid, protected_message_ids=frozenset(panel_ids)):
                    summary["alerts_pruned"] += 1
                    state_dirty = True
                else:
                    remaining_alerts.append(item)
                time.sleep(0.25)
            except Exception as exc:
                logger.warning("Falha transitória ao limpar aviso curto (%s): %s", mid, redact_secrets(exc))
                remaining_alerts.append(item)
        else:
            remaining_alerts.append(item)

    # Deduplicação: mantém no máximo 1 aviso curto ativo no canal (remove imediatamente avisos anteriores duplicados)
    if len(remaining_alerts) > 1:
        remaining_alerts.sort(key=lambda x: int(x.get("sent_at", 0) or 0))
        kept_alert = remaining_alerts[-1]
        for dup in remaining_alerts[:-1]:
            dup_mid = str(dup.get("message_id") or "").strip()
            if not dup_mid:
                continue
            try:
                if discord.delete_message(dup_mid, protected_message_ids=frozenset(panel_ids)):
                    summary["alerts_pruned"] += 1
                    state_dirty = True
                time.sleep(0.25)
            except Exception as exc:
                logger.warning("Falha transitória ao remover aviso curto duplicado (%s): %s", dup_mid, redact_secrets(exc))
        remaining_alerts = [kept_alert]

    if summary["alerts_pruned"]:
        logger.info(
            "[LOBBY LIMPEZA %dh] %d aviso(s) curto(s) antigo(s) removido(s) automaticamente.",
            alert_cleanup_hours,
            summary["alerts_pruned"],
        )
    state["active_alerts"] = remaining_alerts

    # 2. PRIORIDADE 1 & 2 — Veteranos (topo) + Players Monitorados (meio), sempre monitorados sem corte de inatividade
    r_client = relic_client if relic_client is not None else RelicActivityClient()
    p_client = presence_client if presence_client is not None else SteamPresenceClient()

    vet_roster, vet_cache_dirty = _resolve_veteranos_roster(state, r_client)
    if vet_cache_dirty:
        state_dirty = True
    vet_pids_list = [int(r["profile_id"]) for r in vet_roster if int(r.get("profile_id", 0) or 0) > 0]
    vet_pids_set, vet_sids_set = extract_roster_id_sets(vet_roster)

    mon_roster, mon_cache_dirty = _resolve_monitorados_roster(
        state,
        r_client,
        vet_pids=vet_pids_set,
        vet_sids=vet_sids_set,
    )
    if mon_cache_dirty:
        state_dirty = True
    mon_pids_list = [int(r["profile_id"]) for r in mon_roster if int(r.get("profile_id", 0) or 0) > 0]
    mon_pids_set, mon_sids_set = extract_roster_id_sets(mon_roster)
    curated_pids_set = vet_pids_set | mon_pids_set
    curated_sids_set = vet_sids_set | mon_sids_set

    vet_steam_ids = [str(r["steam_id"]) for r in vet_roster if r.get("steam_id")]
    mon_steam_ids = [
        str(r["steam_id"])
        for r in mon_roster
        if r.get("steam_id") and str(r["steam_id"]) not in vet_sids_set
    ]

    # Cache 24h da checagem XML de 'Detalhes dos jogos' + registro separado XML vs Web API de visibilidade in-game
    gd_cache_raw = state.get("steam_gd_cache")
    gd_cache: dict[str, dict[str, Any]] = {
        str(sid): {"hidden": bool(rec.get("hidden")), "ts": int(rec.get("ts", 0) or 0)}
        for sid, rec in (gd_cache_raw.items() if isinstance(gd_cache_raw, dict) else [])
        if STEAM_ID64_VALID_RE.fullmatch(str(sid))
        and isinstance(rec, dict)
        and int(rec.get("ts", 0) or 0) > 0
        and (now - int(rec.get("ts", 0) or 0)) <= STEAM_GD_CACHE_TTL_SEC
    }
    gd_cache_changed = isinstance(gd_cache_raw, dict) and len(gd_cache) != len(gd_cache_raw)

    ingame_vis_raw = state.get("steam_ingame_visible_ts")
    ingame_vis: dict[str, int] = {
        str(sid): int(ts)
        for sid, ts in (ingame_vis_raw.items() if isinstance(ingame_vis_raw, dict) else [])
        if STEAM_ID64_VALID_RE.fullmatch(str(sid))
        and int(ts or 0) > 0
        and (now - int(ts or 0)) <= STEAM_INGAME_VISIBLE_TTL_SEC
    }
    ingame_vis_changed = isinstance(ingame_vis_raw, dict) and len(ingame_vis) != len(ingame_vis_raw)

    ingame_vis_webapi_raw = state.get("steam_ingame_visible_webapi_ts")
    ingame_vis_webapi: dict[str, int] = {
        str(sid): int(ts)
        for sid, ts in (ingame_vis_webapi_raw.items() if isinstance(ingame_vis_webapi_raw, dict) else [])
        if STEAM_ID64_VALID_RE.fullmatch(str(sid))
        and int(ts or 0) > 0
        and (now - int(ts or 0)) <= STEAM_INGAME_VISIBLE_TTL_SEC
    }
    ingame_vis_webapi_changed = isinstance(ingame_vis_webapi_raw, dict) and len(ingame_vis_webapi) != len(
        ingame_vis_webapi_raw
    )

    vet_skip_xml_sids: set[str] = set(gd_cache.keys()) | set(ingame_vis_webapi.keys())
    uses_web_api_curated = bool(getattr(p_client, "uses_web_api", False))
    vet_presence_map = _call_batch_presence(
        p_client,
        vet_steam_ids,
        max_workers=6,
        skip_xml_enrich_sids=vet_skip_xml_sids,
        chunk_pace_sec=0.25,
        max_429_retries=3,
    )
    mon_presence_map: dict[str, dict[str, Any]] = {}
    if mon_steam_ids:
        if uses_web_api_curated:
            time.sleep(0.25)
        mon_presence_map = _call_batch_presence(
            p_client,
            mon_steam_ids,
            max_workers=6,
            skip_xml_enrich_sids=vet_skip_xml_sids,
            chunk_pace_sec=0.25,
            max_429_retries=3,
        )

    def _apply_cached_steam_game_details(pres: dict[str, Any], is_hidden: bool) -> None:
        pres["has_public_game_details"] = not is_hidden
        pres["has_coh3_in_recent_games"] = not is_hidden
        pres["most_played_count"] = 0 if is_hidden else 3
        pres["game_details_checked"] = True

    # Aplica cache 24h de privacidade de jogos e grava novas checagens XML dos Veteranos e Players Monitorados
    for pmap in (vet_presence_map, mon_presence_map):
        for sid, pres in pmap.items():
            if not isinstance(pres, dict) or not pres.get("ok") or not STEAM_ID64_VALID_RE.fullmatch(sid):
                continue
            src = str(pres.get("source") or "xml").strip().lower()
            if src == "web_api" and pres.get("privacy_state") == "public":
                if pres.get("game_details_checked") is False:
                    cached_gd = gd_cache.get(sid)
                    if cached_gd is not None:
                        _apply_cached_steam_game_details(pres, bool(cached_gd["hidden"]))
                elif not pres.get("is_in_coh3") and not str(pres.get("other_game") or "").strip():
                    is_hidden = not bool(pres.get("has_public_game_details", True))
                    prev_gd = gd_cache.get(sid)
                    if prev_gd is None or bool(prev_gd.get("hidden")) != is_hidden:
                        gd_cache[sid] = {"hidden": is_hidden, "ts": now}
                        gd_cache_changed = True

    if gd_cache_changed:
        state["steam_gd_cache"] = gd_cache
        state_dirty = True

    if vet_steam_ids and not any(bool(v.get("ok")) for v in vet_presence_map.values()) and not force:
        logger.warning("[RADAR LOBBY] Comunidade Steam indisponível neste instante; mantendo Painel Vivo anterior.")
        if state_dirty:
            save_state(state_path, state)
        return summary

    fast_sig = repr((_compute_fast_steam_signature(vet_presence_map), _compute_fast_steam_signature(mon_presence_map)))
    prev_fast_sig = str(state.get("last_steam_fast_sig") or "")
    last_sync_ts = int(state.get("last_sync_ts", 0) or 0)

    # Atalho econômico: evita reenvio duplicado se chamado mais de uma vez em menos de 4m30s sem mudança
    if (
        not force
        and has_complete_panel_pair
        and fast_sig == prev_fast_sig
        and (now - last_sync_ts) < PANEL_HEARTBEAT_REFRESH_SEC
    ):
        logger.info(
            "[RADAR LOBBY] Sem mudanças de presença Steam (Painel Vivo %s em dia).",
            ", ".join(panel_ids),
        )
        if state_dirty:
            save_state(state_path, state)
        return summary

    # 3. Enriquecimento dos Veteranos e Players Monitorados na API da Relic + descoberta passiva de brasileiros
    discovered_br_from_matches: dict[int, dict[str, Any]] = {}
    br_participant_matches: dict[int, dict[str, Any]] = {}
    if hasattr(r_client, "fetch_latest_matches_and_br_participants"):
        vet_latest_matches, discovered_br_from_matches, br_participant_matches = (
            r_client.fetch_latest_matches_and_br_participants(vet_pids_list)
        )
    else:
        vet_latest_matches = r_client.fetch_latest_matches_batch(vet_pids_list)

    # Fallback leve via `getPersonalStat` (~15 KB / 10 contas) para qualquer Veterano cujo histórico completo falhou
    missing_vet_match_pids = [pid for pid in vet_pids_list if pid not in vet_latest_matches]
    if missing_vet_match_pids and hasattr(r_client, "fetch_profile_stats_batch"):
        try:
            fallback_vet_stats = r_client.fetch_profile_stats_batch(missing_vet_match_pids, pace_delay_sec=0.15)
            for pid, st in (fallback_vet_stats or {}).items():
                lmd = int(st.get("last_match_date", 0) or 0)
                if lmd > 0:
                    vet_latest_matches[int(pid)] = {
                        "profile_id": int(pid),
                        "match_id": 0,
                        "completion_time": lmd,
                        "mode": str(st.get("last_match_mode") or "Partida"),
                    }
        except Exception as exc:
            logger.debug("Fallback getPersonalStat para Veteranos falhou: %s", redact_secrets(exc))

    elo_cache_raw: dict[str, int] = dict(state.get("elo_cache") or {})
    elo_cache_ts = int(state.get("elo_cache_ts", 0) or 0)
    curated_pids_list = vet_pids_list + [pid for pid in mon_pids_list if pid not in vet_pids_set]
    missing_curated_elos = any(str(pid) not in elo_cache_raw for pid in curated_pids_list)
    if not elo_cache_raw or missing_curated_elos or (now - elo_cache_ts) >= ELO_CACHE_TTL_SEC or force:
        fresh_elos = r_client.fetch_peak_elo_by_profile_ids(curated_pids_list)
        if fresh_elos:
            elo_cache_raw.update({str(k): int(v) for k, v in fresh_elos.items()})
            state["elo_cache"] = elo_cache_raw
            state["elo_cache_ts"] = now
            state_dirty = True

    # Registra contas que exibiram jogo nos últimos 14 dias separando XML (`steam_ingame_visible_ts`)
    # de Steam Web API (`steam_ingame_visible_webapi_ts`), impedindo que visibilidade de amigo na
    # Web API mascare jogos ocultos em eventual fallback XML!
    for pmap in (vet_presence_map, mon_presence_map):
        for sid, pres in pmap.items():
            if not isinstance(pres, dict):
                continue
            if (pres.get("is_in_coh3") or str(pres.get("other_game") or "").strip()) and STEAM_ID64_VALID_RE.fullmatch(sid):
                src = str(pres.get("source") or "xml").strip().lower()
                if src == "web_api":
                    prev_ts = int(ingame_vis_webapi.get(sid, 0) or 0)
                    if (now - prev_ts) >= STEAM_INGAME_VISIBLE_REFRESH_SEC:
                        ingame_vis_webapi[sid] = now
                        ingame_vis_webapi_changed = True
                else:
                    prev_ts = int(ingame_vis.get(sid, 0) or 0)
                    if (now - prev_ts) >= STEAM_INGAME_VISIBLE_REFRESH_SEC:
                        ingame_vis[sid] = now
                        ingame_vis_changed = True
    if ingame_vis_changed:
        state["steam_ingame_visible_ts"] = ingame_vis
        state_dirty = True
    if ingame_vis_webapi_changed:
        state["steam_ingame_visible_webapi_ts"] = ingame_vis_webapi
        state_dirty = True
    vet_known_ingame_sids: set[str] = set(ingame_vis.keys())
    vet_known_ingame_webapi_sids: set[str] = set(ingame_vis_webapi.keys())

    # Enriquecimento Relic ao vivo dos Players Monitorados (`getPersonalStat` em lote + histórico para jogos ocultos/vigília prioritária)
    mon_latest_matches: dict[int, dict[str, Any]] = {
        int(pid): m
        for pid, m in br_participant_matches.items()
        if int(pid) in mon_pids_set and isinstance(m, dict)
    }
    mon_recent_cutoff_sec = RECENT_RELIC_WINDOW_MINUTES * 60
    if mon_pids_list and hasattr(r_client, "fetch_profile_stats_batch"):
        try:
            mon_stats = r_client.fetch_profile_stats_batch(mon_pids_list, pace_delay_sec=0.15)
            mon_row_by_pid = {int(r["profile_id"]): r for r in mon_roster if int(r.get("profile_id", 0) or 0) > 0}
            mon_elo_updated = False
            for pid, st in (mon_stats or {}).items():
                if not isinstance(st, dict):
                    continue
                ip = int(pid)
                elo_val = max(0, int(st.get("max_elo", 0) or 0))
                if elo_val > int(elo_cache_raw.get(str(ip), 0) or 0):
                    elo_cache_raw[str(ip)] = elo_val
                    mon_elo_updated = True
                lmd = int(st.get("last_match_date", 0) or 0)
                if lmd > 0:
                    prev_m = mon_latest_matches.get(ip)
                    if prev_m is None or lmd > int(prev_m.get("completion_time", 0) or 0):
                        mon_latest_matches[ip] = {
                            "profile_id": ip,
                            "match_id": 0,
                            "completion_time": lmd,
                            "mode": str(st.get("last_match_mode") or "Partida"),
                        }
                mrow = mon_row_by_pid.get(ip)
                if mrow is not None:
                    live_al = strip_unsafe_chars(st.get("alias") or "")[:48]
                    if live_al and not live_al.startswith("Jogador "):
                        _, nick_chg, new_live = resolve_nick_change_display(
                            str(mrow.get("original_alias") or live_al),
                            live_al,
                            mrow.get("known_aliases") or (),
                            pin_alias=bool(mrow.get("pin_alias")),
                            smurf_of=mrow.get("smurf_of"),
                        )
                        if nick_chg and new_live:
                            mrow["current_alias"] = new_live
            if mon_elo_updated:
                state["elo_cache"] = elo_cache_raw
                state_dirty = True
        except Exception as exc:
            logger.debug("Falha transitória ao consultar stats Relic dos Players Monitorados: %s", redact_secrets(exc))

    # Cache persistente 24h de histórico completo (Custom / vs IA + ranqueadas) para Players Monitorados
    # sem ranqueada recente (>14d), garantindo que a ressalva de inatividade >=30d e o corte <1200 >=15d
    # jamais penalizem quem joga partidas Customizadas ou vs IA!
    mon_hist_cache_raw = state.get("monitored_hist_match_cache")
    mon_hist_cache: dict[str, dict[str, Any]] = {}
    mon_hist_cache_dirty = False
    if isinstance(mon_hist_cache_raw, dict):
        for k_pid, rec in mon_hist_cache_raw.items():
            if not str(k_pid).isdigit() or not isinstance(rec, dict):
                mon_hist_cache_dirty = True
                continue
            ipid = int(k_pid)
            if ipid not in mon_pids_set:
                mon_hist_cache_dirty = True
                continue
            chk_ts = int(rec.get("checked_ts", 0) or 0)
            ct_val = int(rec.get("ct", 0) or 0)
            mode_val = str(rec.get("mode") or "Partida")[:32]
            if chk_ts > 0 and (now - chk_ts) <= (MONITORED_HIST_CACHE_TTL_SEC * 7):
                mon_hist_cache[str(ipid)] = {"ct": ct_val, "mode": mode_val, "checked_ts": chk_ts}
                if ct_val > 0:
                    prev_m = mon_latest_matches.get(ipid)
                    if prev_m is None or ct_val > int(prev_m.get("completion_time", 0) or 0):
                        mon_latest_matches[ipid] = {
                            "profile_id": ipid,
                            "match_id": 0,
                            "completion_time": ct_val,
                            "mode": mode_val,
                        }
            else:
                mon_hist_cache_dirty = True

    # Contas Monitoradas em vigília prioritária (`priority_watch`, ex.: Sgt.Yoda), online com jogos ocultos,
    # ou sem ranqueada recente (>14d) e ainda sem checagem 24h do histórico completo (Custom / vs IA):
    mon_hist_candidates: list[int] = []
    mon_stale_online_candidates: list[int] = []
    mon_stale_offline_candidates: list[int] = []
    stale_ranked_cutoff_sec = 14 * 86400
    for mrow in mon_roster:
        mpid = int(mrow.get("profile_id", 0) or 0)
        msid = str(mrow.get("steam_id") or "")
        mpres = mon_presence_map.get(msid) or {}
        if mpid <= 0 or mpres.get("is_in_coh3"):
            continue
        cur_m = mon_latest_matches.get(mpid)
        cur_ct = int(cur_m.get("completion_time", 0) or 0) if cur_m else 0
        if cur_ct > 0 and (now - cur_ct) <= mon_recent_cutoff_sec:
            continue
        is_prio = bool(mrow.get("priority_watch"))
        is_hidden_online = (
            bool(mpres.get("is_online_steam"))
            and not mpres.get("other_game")
            and not mpres.get("is_away")
            and not mpres.get("is_snooze")
            and not mpres.get("is_busy")
            and (
                steam_presence_hides_coh3_game(
                    mpres,
                    known_ingame_visible_sids=vet_known_ingame_sids,
                    known_ingame_visible_webapi_sids=vet_known_ingame_webapi_sids,
                )
                or str(mpres.get("online_state") or "").lower() == "in-game"
            )
        )
        if is_prio or is_hidden_online:
            mon_hist_candidates.append(mpid)
        elif cur_ct > 0 and (now - cur_ct) >= stale_ranked_cutoff_sec:
            cached_h = mon_hist_cache.get(str(mpid))
            if cached_h is None or (now - int(cached_h.get("checked_ts", 0) or 0)) >= MONITORED_HIST_CACHE_TTL_SEC:
                if bool(mpres.get("is_online_steam")):
                    mon_stale_online_candidates.append(mpid)
                else:
                    mon_stale_offline_candidates.append(mpid)

    stale_slice = (mon_stale_online_candidates + mon_stale_offline_candidates)[:MAX_MONITORED_STALE_HIST_CHECK]
    mon_hist_batch = list(dict.fromkeys(mon_hist_candidates[:20] + stale_slice))
    if mon_hist_batch and hasattr(r_client, "fetch_latest_matches_batch"):
        try:
            mon_hist_matches = _call_latest_matches_batch(r_client, mon_hist_batch, max_workers=3)
            for pid in mon_hist_batch:
                m = mon_hist_matches.get(pid)
                ct = int(m.get("completion_time", 0) or 0) if isinstance(m, dict) else 0
                mode_lbl = str(m.get("mode") or "Partida")[:32] if isinstance(m, dict) else "Partida"
                if ct > 0:
                    prev_m = mon_latest_matches.get(pid)
                    if prev_m is None or ct > int(prev_m.get("completion_time", 0) or 0):
                        mon_latest_matches[pid] = m
                if pid in stale_slice or ct > 0:
                    mon_hist_cache[str(pid)] = {"ct": ct, "mode": mode_lbl, "checked_ts": now}
                    mon_hist_cache_dirty = True
        except Exception as exc:
            logger.debug("Falha transitória ao consultar histórico Relic dos Players Monitorados: %s", redact_secrets(exc))

    if mon_hist_cache_dirty:
        state["monitored_hist_match_cache"] = mon_hist_cache
        state_dirty = True

    vet_elo_by_pid = {int(k): int(v) for k, v in elo_cache_raw.items() if str(k).isdigit()}
    mon_elo_by_pid = dict(vet_elo_by_pid)

    # Diagnóstico leve de privacidade Steam dos Veteranos (identifica perfis privados/amigos/jogos ocultos)
    vet_privacy_diag = _build_veteranos_privacy_diagnostics(
        vet_roster,
        vet_presence_map,
        vet_latest_matches,
        now=now,
        known_ingame_visible_sids=vet_known_ingame_sids,
        known_ingame_visible_webapi_sids=vet_known_ingame_webapi_sids,
    )
    if vet_privacy_diag and vet_privacy_diag != state.get("veteranos_steam_privacy"):
        state["veteranos_steam_privacy"] = vet_privacy_diag
        state_dirty = True
    if vet_privacy_diag:
        alias_by_pid = {int(r["profile_id"]): str(r.get("original_alias") or r["profile_id"]) for r in vet_roster}
        priv_names = [
            f"{alias_by_pid.get(int(pid), pid)}({st})"
            for pid, st in sorted(vet_privacy_diag.items(), key=lambda kv: alias_by_pid.get(int(kv[0]), kv[0]).lower())
            if st in ("private", "friendsonly", "usersonly")
        ]
        hidden_games = [
            alias_by_pid.get(int(pid), pid)
            for pid, st in sorted(vet_privacy_diag.items(), key=lambda kv: alias_by_pid.get(int(kv[0]), kv[0]).lower())
            if st == "public_games_hidden"
        ]
        pub_cnt = sum(1 for st in vet_privacy_diag.values() if st == "public")
        logger.info(
            "[RADAR VETERANOS PRIVACIDADE] Públicos: %d | Privados/Amigos: %d%s | Jogos ocultos (suspeito): %d%s",
            pub_cnt,
            len(priv_names),
            f" [{', '.join(priv_names)}]" if priv_names else "",
            len(hidden_games),
            f" [{', '.join(hidden_games)}]" if hidden_games else "",
        )

    # 4. PRIORIDADE 3 — Categoria "Outros Brasileiros" (ativos <=15d exibidos no card + vigília silenciosa permanente de TODOS os ~2.5k BRs)
    community_cache = load_community_cache(comm_path)
    community_players: dict[str, dict[str, Any]] = dict(community_cache.get("players") or {})
    raw_dormant = community_cache.get("dormant_players")
    dormant_players: dict[str, dict[str, Any]] = dict(raw_dormant) if isinstance(raw_dormant, dict) else {}
    community_updated_at = int(community_cache.get("updated_at", 0) or 0)
    community_schema_ver = int(community_cache.get("schema_version", 0) or 0)
    community_dirty = False
    reactivated_count = 0

    # Carrega o histórico persistente multi-era (`alias_history.json`) para sincronizar TODOS os BRs
    # (CoH3 inativos >15d/>90d + legados CoH1/CoH2/grupos Steam BR) na vigília silenciosa de 5 min!
    hist_doc = load_alias_history(hist_path)
    hist_dirty = False

    active_coh3_cutoff = now - OTHER_BR_ACTIVE_MATCH_WINDOW_SEC
    dormant_retention_cutoff = (now - OTHER_BR_DORMANT_RETENTION_SEC) if OTHER_BR_DORMANT_RETENTION_SEC > 0 else 0

    def _reactivate_dormant_before_merge(item: dict[str, Any]) -> bool:
        """Se o jogador estava em `dormant_players` e voltou à ativa (<=15d), devolve o registro preservando histórico."""
        ipid = int(item.get("profile_id", 0) or 0)
        ilmd = int(item.get("last_match_date", 0) or 0)
        if ipid <= 0 or ilmd < active_coh3_cutoff or ipid in curated_pids_set:
            return False
        key = str(ipid)
        if key in dormant_players and key not in community_players:
            prev_dormant = dormant_players.pop(key)
            if isinstance(prev_dormant, dict):
                community_players[key] = prev_dormant
            return True
        return False

    # Move inativos (>15d) para `dormant_players` (vigília silenciosa permanente, SEM descarte por 90d!) e remove Veteranos/Monitorados/inválidos/estrangeiros vazados
    hist_players_map = hist_doc.get("players") if isinstance(hist_doc.get("players"), dict) else {}

    def _is_confirmed_hist_expat(hrec: Any) -> bool:
        if not isinstance(hrec, dict):
            return False
        hc2 = str(hrec.get("coh2_country") or "").strip().lower()
        hc1 = str(hrec.get("coh1_country") or "").strip().lower()
        hc1_m = int(hrec.get("coh1_total_matches", 0) or 0)
        if hc2 == "br" or (hc1 == "br" and hc1_m >= 15):
            return True
        mig_obj = hrec.get("country_migration")
        if isinstance(mig_obj, dict):
            mig_ev = str(mig_obj.get("evidence") or "").strip().lower()
            if mig_ev and mig_ev != "era_country_shift":
                return True
        return False

    expat_outros_pids_set, _ = extract_roster_id_sets(OUTROS_BR_EMIGRADOS)

    foreign_reg_path = comm_path.parent / SUSPECTED_FOREIGN_BR_PATH.name
    foreign_registry = load_suspected_foreign_br_registry(foreign_reg_path)
    verified_foreign_status_map = get_verified_foreign_status_map(foreign_registry)
    confirmed_foreign_pids = get_confirmed_foreign_removed_pids(foreign_registry)
    confirmed_foreign_sids = get_confirmed_foreign_removed_steam_ids(foreign_registry)
    excluded_other_br_pids = curated_pids_set | confirmed_foreign_pids
    excluded_other_br_sids = curated_sids_set | confirmed_foreign_sids

    def _is_leaked_foreign_cache_row(row_obj: dict[str, Any], row_pid: int) -> bool:
        if row_pid in mon_pids_set or row_pid in expat_outros_pids_set:
            return False
        rsid_chk = str(row_obj.get("steam_id") or "").replace("/steam/", "").strip()
        if row_pid in confirmed_foreign_pids or (rsid_chk and rsid_chk in confirmed_foreign_sids):
            return True
        if str(row_obj.get("br_source") or "").strip() != "alias_history":
            return False
        rflag = str(row_obj.get("flag_country") or "").strip().lower()
        if rflag in ("", "br"):
            return False
        return not _is_confirmed_hist_expat(hist_players_map.get(str(row_pid)))

    moved_to_dormant = 0
    pruned_inactive = 0
    for k in list(community_players.keys()):
        row = community_players[k]
        rpid = int(row.get("profile_id", 0) or 0) if isinstance(row, dict) else 0
        rsid = str(row.get("steam_id") or "").strip() if isinstance(row, dict) else ""
        rlmd = int(row.get("last_match_date", 0) or 0) if isinstance(row, dict) else 0
        if not isinstance(row, dict) or rpid in excluded_other_br_pids or rsid in excluded_other_br_sids or rpid <= 0 or _is_leaked_foreign_cache_row(row, rpid):
            del community_players[k]
            community_dirty = True
        elif rlmd < active_coh3_cutoff:
            del community_players[k]
            community_dirty = True
            if (dormant_retention_cutoff <= 0 or rlmd >= dormant_retention_cutoff) and STEAM_ID64_VALID_RE.fullmatch(rsid):
                dormant_players[str(rpid)] = row
                moved_to_dormant += 1
            else:
                pruned_inactive += 1

    # Higieniza `dormant_players`: remove Veteranos/Monitorados/inválidos/duplicados/estrangeiros confirmados; promove se voltou <=15d
    for k in list(dormant_players.keys()):
        row = dormant_players[k]
        rpid = int(row.get("profile_id", 0) or 0) if isinstance(row, dict) else 0
        rsid = str(row.get("steam_id") or "").strip() if isinstance(row, dict) else ""
        rlmd = int(row.get("last_match_date", 0) or 0) if isinstance(row, dict) else 0
        if (
            not isinstance(row, dict)
            or rpid <= 0
            or not STEAM_ID64_VALID_RE.fullmatch(rsid)
            or rpid in excluded_other_br_pids
            or rsid in excluded_other_br_sids
            or str(rpid) in community_players
            or _is_leaked_foreign_cache_row(row, rpid)
            or (dormant_retention_cutoff > 0 and rlmd < dormant_retention_cutoff)
        ):
            del dormant_players[k]
            community_dirty = True
        elif rlmd >= active_coh3_cutoff:
            community_players[str(rpid)] = dormant_players.pop(k)
            community_dirty = True
            reactivated_count += 1

    # Garante presença dos brasileiros emigrados movidos para `Outros Brasileiros` (`OUTROS_BR_EMIGRADOS`)
    # preservando bandeira real de residência + badge `BR EXT` sem colocá-los em `Players Monitorados`
    for exp_row in OUTROS_BR_EMIGRADOS:
        epid = int(exp_row.get("profile_id", 0) or 0)
        esid = str(exp_row.get("steam_id") or "").replace("/steam/", "").strip()
        if (
            epid <= 0
            or epid in curated_pids_set
            or not STEAM_ID64_VALID_RE.fullmatch(esid)
            or esid in curated_sids_set
        ):
            continue
        eflag = normalize_flag_country(exp_row.get("flag_country") or exp_row.get("country"))
        existing_exp = community_players.get(str(epid)) or dormant_players.get(str(epid))
        if isinstance(existing_exp, dict):
            if eflag and eflag != "br" and existing_exp.get("flag_country") != eflag:
                existing_exp["flag_country"] = eflag
                community_dirty = True
            continue
        hrec_exp = hist_players_map.get(str(epid)) if isinstance(hist_players_map, dict) else None
        elmd = int(hrec_exp.get("coh3_last_match_date", 0) or 0) if isinstance(hrec_exp, dict) else 0
        ematches = int(hrec_exp.get("coh3_total_matches", 0) or 0) if isinstance(hrec_exp, dict) else 0
        e_alias = str(exp_row.get("original_alias") or "").strip() or f"Jogador {epid}"
        exp_seed: dict[str, Any] = {
            "profile_id": epid,
            "steam_id": esid,
            "alias": e_alias,
            "max_elo": 0,
            "last_match_date": elmd,
            "total_matches": ematches,
            "br_source": "manual_other_br",
        }
        if eflag and eflag != "br":
            exp_seed["flag_country"] = eflag
        target_pool_exp = community_players if elmd >= active_coh3_cutoff else dormant_players
        min_lmd_exp = active_coh3_cutoff if elmd >= active_coh3_cutoff else 0
        if _merge_player_into_community(
            target_pool_exp,
            exp_seed,
            vet_pids=curated_pids_set,
            vet_sids=curated_sids_set,
            min_last_match_date=min_lmd_exp,
            replace_matches=False,
        ):
            community_dirty = True

    # Sincroniza TODOS os brasileiros de CoH3 catalogados em `alias_history.json` para monitoramento contínuo:
    # ativos <=15d em `community_players`; inativos (>15d, inclusive >90d/sem partida recente) em `dormant_players`
    seeded_from_history = 0
    for raw_pid, hrec in (hist_doc.get("players") or {}).items():
        if not isinstance(hrec, dict):
            continue
        hpid = int(hrec.get("profile_id", 0) or (int(raw_pid) if str(raw_pid).isdigit() else 0))
        hsid = str(hrec.get("steam_id") or "").replace("/steam/", "").strip()
        if (
            hpid <= 0
            or hpid in excluded_other_br_pids
            or not STEAM_ID64_VALID_RE.fullmatch(hsid)
            or hsid in excluded_other_br_sids
            or str(hpid) in community_players
            or str(hpid) in dormant_players
        ):
            continue
        hc3 = str(hrec.get("coh3_country") or "").strip().lower()
        is_confirmed_br_hist = (
            hc3 in ("br", "")
            or _is_confirmed_hist_expat(hrec)
        )
        if not is_confirmed_br_hist:
            continue
        hlmd = int(hrec.get("coh3_last_match_date", 0) or 0)
        h_alias = str(hrec.get("canonical_alias") or hrec.get("current_alias") or "").strip() or f"Jogador {hpid}"
        h_cur = str(hrec.get("current_alias") or "").strip()
        h_flag = normalize_flag_country(hc3)
        seed_item: dict[str, Any] = {
            "profile_id": hpid,
            "steam_id": hsid,
            "alias": h_alias,
            "max_elo": 0,
            "last_match_date": hlmd,
            "total_matches": int(hrec.get("coh3_total_matches", 0) or 0),
            "br_source": "alias_history",
        }
        if h_cur and h_cur.casefold() != h_alias.casefold():
            seed_item["current_alias"] = h_cur
        if h_flag and h_flag != "br":
            seed_item["flag_country"] = h_flag
        target_pool = community_players if hlmd >= active_coh3_cutoff else dormant_players
        min_lmd = active_coh3_cutoff if hlmd >= active_coh3_cutoff else 0
        if _merge_player_into_community(
            target_pool,
            seed_item,
            vet_pids=excluded_other_br_pids,
            vet_sids=excluded_other_br_sids,
            min_last_match_date=min_lmd,
            replace_matches=False,
        ):
            seeded_from_history += 1
            community_dirty = True

    if moved_to_dormant or pruned_inactive or seeded_from_history:
        logger.info(
            "[RADAR COMUNIDADE BR] Vigília permanente ativa (corte visível <=%dd): %d movido(s) p/ silencioso | +%d semeado(s) do catálogo multi-era | total silencioso=%d.",
            OTHER_BR_ACTIVE_COH3_DAYS,
            moved_to_dormant,
            seeded_from_history,
            len(dormant_players),
        )

    # Atualização periódica (12h) ou migração de esquema (total_matches) do catálogo global de brasileiros (ativos + inativos)
    need_discovery = (
        (not community_players)
        or (community_schema_ver < COMMUNITY_SCHEMA_VERSION)
        or ((now - community_updated_at) >= COMMUNITY_DISCOVERY_TTL_SEC)
    )
    if need_discovery and (
        hasattr(r_client, "discover_br_players_from_open_data")
        or hasattr(r_client, "discover_br_players_from_relic_sa")
    ):
        discovered: dict[int, dict[str, Any]] = {}
        source_lbl = ""
        if hasattr(r_client, "discover_br_players_from_open_data"):
            try:
                od_discovered = r_client.discover_br_players_from_open_data(now_ts=now)
                for item in (od_discovered or {}).values():
                    _merge_discovered_br_player(discovered, accumulate_matches=False, **item)
                if od_discovered:
                    source_lbl = "open_data"
            except Exception as exc:
                logger.warning("Falha na descoberta COH3 Stats Open Data: %s", redact_secrets(exc))

        if hasattr(r_client, "discover_br_players_from_relic_sa"):
            try:
                sa_discovered = r_client.discover_br_players_from_relic_sa(max_pages_per_board=4)
                for item in (sa_discovered or {}).values():
                    _merge_discovered_br_player(discovered, accumulate_matches=False, **item)
                if sa_discovered:
                    source_lbl = f"{source_lbl}+relic_sa" if source_lbl else "relic_sa"
            except Exception as exc:
                logger.warning("Falha na descoberta Relic SA: %s", redact_secrets(exc))

        if discovered:
            for item in discovered.values():
                ilmd = int(item.get("last_match_date", 0) or 0)
                if ilmd >= active_coh3_cutoff:
                    if _reactivate_dormant_before_merge(item):
                        reactivated_count += 1
                        community_dirty = True
                    if _merge_player_into_community(
                        community_players,
                        item,
                        vet_pids=excluded_other_br_pids,
                        vet_sids=excluded_other_br_sids,
                        min_last_match_date=active_coh3_cutoff,
                        replace_matches=False,
                    ):
                        community_dirty = True
                elif (dormant_retention_cutoff <= 0 or ilmd >= dormant_retention_cutoff) and str(int(item.get("profile_id", 0) or 0)) not in community_players:
                    if _merge_player_into_community(
                        dormant_players,
                        item,
                        vet_pids=excluded_other_br_pids,
                        vet_sids=excluded_other_br_sids,
                        min_last_match_date=dormant_retention_cutoff,
                        replace_matches=False,
                    ):
                        community_dirty = True
            community_cache["schema_version"] = COMMUNITY_SCHEMA_VERSION
            community_cache["updated_at"] = now
            community_cache["source"] = source_lbl
            community_dirty = True
            logger.info(
                "[RADAR COMUNIDADE BR] Catálogo atualizado (%s): %d Outros Brasileiros ativos no CoH3 (<=%dd) | %d em vigília silenciosa.",
                source_lbl or "cache",
                len(community_players),
                OTHER_BR_ACTIVE_COH3_DAYS,
                len(dormant_players),
            )

    # Monitoramento periódico (24h) dos grupos Steam brasileiros de Company of Heroes:
    # descobre brasileiros não-mencionados e adiciona ao catálogo ativo/silencioso e ao histórico de legados!
    last_groups_scan_ts = int(state.get("last_steam_groups_scan_ts", 0) or 0)
    if (
        (now - last_groups_scan_ts) >= STEAM_GROUP_SCAN_TTL_SEC
        and hasattr(p_client, "fetch_group_member_steam_ids")
        and hasattr(r_client, "fetch_profile_stats_by_steam_ids")
    ):
        try:
            known_group_sids = (
                set(excluded_other_br_sids)
                | {str(r.get("steam_id") or "") for r in community_players.values() if isinstance(r, dict)}
                | {str(r.get("steam_id") or "") for r in dormant_players.values() if isinstance(r, dict)}
                | set((hist_doc.get("legacy_br_players") or {}).keys())
            )
            new_group_sids: list[str] = []
            seen_grp_sids: set[str] = set()
            for slug in BRAZILIAN_COH_STEAM_GROUPS:
                for sid in p_client.fetch_group_member_steam_ids(slug, max_pages=6):
                    if sid not in seen_grp_sids and sid not in known_group_sids and STEAM_ID64_VALID_RE.fullmatch(sid):
                        seen_grp_sids.add(sid)
                        new_group_sids.append(sid)
            grp_added_coh3 = 0
            grp_added_legacy = 0
            if new_group_sids:
                grp_stats = r_client.fetch_profile_stats_by_steam_ids(new_group_sids[:1200], pace_delay_sec=0.18)
                found_coh3_sids: set[str] = set()
                for gpid, gst in (grp_stats or {}).items():
                    if not isinstance(gst, dict):
                        continue
                    gsid = str(gst.get("steam_id") or "").replace("/steam/", "").strip()
                    if gsid:
                        found_coh3_sids.add(gsid)
                    if gpid in excluded_other_br_pids or gsid in excluded_other_br_sids or not STEAM_ID64_VALID_RE.fullmatch(gsid):
                        continue
                    gctry = str(gst.get("country") or "").strip().lower()
                    if gctry not in ("br", ""):
                        continue
                    glmd = int(gst.get("last_match_date", 0) or 0)
                    gitem = {
                        "profile_id": int(gpid),
                        "steam_id": gsid,
                        "alias": str(gst.get("alias") or ""),
                        "max_elo": int(gst.get("max_elo", 0) or 0),
                        "last_match_date": glmd,
                        "total_matches": int(gst.get("total_matches", 0) or 0),
                        "br_source": "steam_group_br",
                    }
                    if glmd >= active_coh3_cutoff:
                        if _merge_player_into_community(
                            community_players,
                            gitem,
                            vet_pids=excluded_other_br_pids,
                            vet_sids=excluded_other_br_sids,
                            min_last_match_date=active_coh3_cutoff,
                            replace_matches=False,
                        ):
                            grp_added_coh3 += 1
                            community_dirty = True
                    elif str(int(gpid)) not in community_players:
                        if _merge_player_into_community(
                            dormant_players,
                            gitem,
                            vet_pids=excluded_other_br_pids,
                            vet_sids=excluded_other_br_sids,
                            min_last_match_date=0,
                            replace_matches=False,
                        ):
                            grp_added_coh3 += 1
                            community_dirty = True
                for sid in new_group_sids[:1200]:
                    if sid not in found_coh3_sids:
                        if record_legacy_br_player(
                            hist_doc,
                            steam_id=sid,
                            alias="",
                            source="steam_group_br",
                            era="steam_group",
                            country="br",
                            seen_ts=now,
                        ):
                            grp_added_legacy += 1
                            hist_dirty = True
            state["last_steam_groups_scan_ts"] = now
            state_dirty = True
            if grp_added_coh3 or grp_added_legacy:
                logger.info(
                    "[RADAR GRUPOS STEAM BR] %d grupos monitorados -> +%d novos CoH3 BR | +%d legados sem CoH3 em vigília silenciosa.",
                    len(BRAZILIAN_COH_STEAM_GROUPS),
                    grp_added_coh3,
                    grp_added_legacy,
                )
        except Exception as exc:
            logger.warning("Falha transitória ao monitorar grupos Steam BR de CoH: %s", redact_secrets(exc))

    # Descoberta passiva (zero chamadas extras) de participantes brasileiros ativos no CoH3 (<= 15d) — também reativa inativos!
    for item in discovered_br_from_matches.values():
        ipid_chk = int(item.get("profile_id", 0) or 0)
        isid_chk = str(item.get("steam_id") or "").replace("/steam/", "").strip()
        if ipid_chk in confirmed_foreign_pids or (isid_chk and isid_chk in confirmed_foreign_sids):
            continue
        was_dormant = _reactivate_dormant_before_merge(item)
        if _merge_player_into_community(
            community_players,
            item,
            vet_pids=excluded_other_br_pids,
            vet_sids=excluded_other_br_sids,
            min_last_match_date=active_coh3_cutoff,
        ):
            community_dirty = True
        if was_dormant:
            reactivated_count += 1
            community_dirty = True
            logger.info(
                "[RADAR COMUNIDADE BR] Jogador inativo (>%dd) reativado por partida recente: %s (pid=%d).",
                OTHER_BR_ACTIVE_COH3_DAYS,
                item.get("alias") or item.get("profile_id"),
                int(item.get("profile_id", 0) or 0),
            )

    rotation_offset = int(state.get("other_br_rotation_offset", 0) or 0)
    uses_web_api = bool(getattr(p_client, "uses_web_api", False))
    other_scan_cap = MAX_OTHER_BR_ACTIVE_WEB_API if uses_web_api else MAX_OTHER_BR_ACTIVE_PER_CYCLE
    selected_others, next_rotation_offset = _select_other_br_candidates(
        community_players,
        now=now,
        rotation_offset=rotation_offset,
        max_per_cycle=other_scan_cap,
    )
    if next_rotation_offset != rotation_offset:
        state["other_br_rotation_offset"] = next_rotation_offset
        state_dirty = True

    other_steam_ids = [str(r["steam_id"]) for r in selected_others if r.get("steam_id")]
    other_skip_xml_sids: set[str] = set()
    for row in selected_others:
        sid = str(row.get("steam_id") or "")
        if not sid:
            continue
        gd_ts = int(row.get("steam_gd_checked_ts", 0) or 0)
        ig_webapi_ts = int(row.get("last_seen_ingame_webapi_ts", 0) or 0)
        if (gd_ts > 0 and (now - gd_ts) <= STEAM_GD_CACHE_TTL_SEC) or (
            ig_webapi_ts > 0 and (now - ig_webapi_ts) <= STEAM_INGAME_VISIBLE_TTL_SEC
        ):
            other_skip_xml_sids.add(sid)

    # Vigília silenciosa permanente via Steam Web API (100 SteamIDs/req, zero XML):
    # 1) Brasileiros inativos de CoH3 (`dormant_players`, sem limite de 90 dias);
    # 2) Brasileiros legados de CoH1/CoH2/Grupos Steam BR sem CoH3 (`legacy_br_players`).
    # Rotaciona em fatias corteses por ciclo de 5 min para varrer 100% da base sem disparar HTTP 429
    # na Steam Web API e JAMAIS interferir na consulta prioritária dos Outros Brasileiros ativos (<=15d)!
    dormant_watch: list[dict[str, Any]] = []
    dormant_steam_ids: list[str] = []
    if uses_web_api and dormant_players:
        dormant_sorted = sorted(
            (
                row
                for row in dormant_players.values()
                if isinstance(row, dict)
                and int(row.get("profile_id", 0) or 0) > 0
                and STEAM_ID64_VALID_RE.fullmatch(str(row.get("steam_id") or "").strip())
            ),
            key=lambda r: (
                -int(r.get("last_match_date", 0) or 0),
                -int(r.get("max_elo", 0) or 0),
                int(r.get("profile_id", 0) or 0),
            ),
        )[:MAX_OTHER_BR_DORMANT_WATCH_WEB_API]
        if len(dormant_sorted) > SILENT_DORMANT_PER_CYCLE_WEB_API:
            d_off = int(state.get("silent_dormant_offset", 0) or 0) % len(dormant_sorted)
            d_slice = dormant_sorted[d_off : d_off + SILENT_DORMANT_PER_CYCLE_WEB_API]
            if len(d_slice) < SILENT_DORMANT_PER_CYCLE_WEB_API:
                d_slice += dormant_sorted[: SILENT_DORMANT_PER_CYCLE_WEB_API - len(d_slice)]
            dormant_watch = d_slice
            next_d_off = (d_off + SILENT_DORMANT_PER_CYCLE_WEB_API) % len(dormant_sorted)
            if next_d_off != int(state.get("silent_dormant_offset", 0) or 0):
                state["silent_dormant_offset"] = next_d_off
                state_dirty = True
        else:
            dormant_watch = dormant_sorted
        dormant_steam_ids = [str(r["steam_id"]) for r in dormant_watch]

    already_watched_sids = set(excluded_other_br_sids) | set(other_steam_ids) | set(dormant_steam_ids)
    legacy_watch: list[dict[str, Any]] = []
    legacy_steam_ids: list[str] = []
    if uses_web_api and isinstance(hist_doc.get("legacy_br_players"), dict):
        all_legacy_pairs: list[tuple[str, dict[str, Any]]] = []
        for lsid, lrec in hist_doc["legacy_br_players"].items():
            clean_lsid = str((lrec.get("steam_id") if isinstance(lrec, dict) else "") or lsid or "").strip()
            if not STEAM_ID64_VALID_RE.fullmatch(clean_lsid) or clean_lsid in already_watched_sids:
                continue
            already_watched_sids.add(clean_lsid)
            all_legacy_pairs.append((clean_lsid, lrec if isinstance(lrec, dict) else {"steam_id": clean_lsid}))
            if len(all_legacy_pairs) >= MAX_LEGACY_BR_WATCH_WEB_API:
                break
        if len(all_legacy_pairs) > SILENT_LEGACY_PER_CYCLE_WEB_API:
            l_off = int(state.get("silent_legacy_offset", 0) or 0) % len(all_legacy_pairs)
            l_slice = all_legacy_pairs[l_off : l_off + SILENT_LEGACY_PER_CYCLE_WEB_API]
            if len(l_slice) < SILENT_LEGACY_PER_CYCLE_WEB_API:
                l_slice += all_legacy_pairs[: SILENT_LEGACY_PER_CYCLE_WEB_API - len(l_slice)]
            next_l_off = (l_off + SILENT_LEGACY_PER_CYCLE_WEB_API) % len(all_legacy_pairs)
            if next_l_off != int(state.get("silent_legacy_offset", 0) or 0):
                state["silent_legacy_offset"] = next_l_off
                state_dirty = True
        else:
            l_slice = all_legacy_pairs
        legacy_steam_ids = [pair[0] for pair in l_slice]
        legacy_watch = [pair[1] for pair in l_slice]

    # 1º lote prioritário: Outros Brasileiros ATIVOS (<=15d) — isolado com pacing cortês, backoff de 429
    # e sem fallback XML em massa quando a Steam Web API está configurada (evita tempestade 429 no steamcommunity).
    other_presence_map: dict[str, dict[str, Any]] = {}
    if other_steam_ids:
        if uses_web_api:
            time.sleep(0.35)
        other_presence_map = _call_batch_presence(
            p_client,
            other_steam_ids,
            max_workers=5,
            pace_delay_sec=0.05,
            stop_on_rate_limit=True,
            skip_xml_enrich_sids=other_skip_xml_sids,
            enrich_free_online_xml=False,
            chunk_pace_sec=0.30,
            max_429_retries=3,
            allow_xml_fallback=not uses_web_api,
        )
        other_ok_n = sum(1 for pr in other_presence_map.values() if isinstance(pr, dict) and pr.get("ok"))
        other_coh3_n = sum(1 for pr in other_presence_map.values() if isinstance(pr, dict) and pr.get("is_in_coh3"))
        other_steam_n = sum(
            1
            for pr in other_presence_map.values()
            if isinstance(pr, dict) and pr.get("is_online_steam") and not pr.get("is_in_coh3")
        )
        logger.info(
            "[RADAR OUTROS BR STEAM] %d/%d perfis ok | %d no CoH3 | %d online na Steam (web_api=%s, rate_limited=%s).",
            other_ok_n,
            len(other_steam_ids),
            other_coh3_n,
            other_steam_n,
            uses_web_api,
            bool(getattr(p_client, "last_web_api_rate_limited", False)),
        )

    # 2º lote secundário: Vigília silenciosa rotativa (dormentes CoH3 + legados CoH1/CoH2) — nunca afeta os ativos acima
    silent_scan_ids = list(dict.fromkeys(dormant_steam_ids + legacy_steam_ids))
    if silent_scan_ids:
        if getattr(p_client, "last_web_api_rate_limited", False):
            logger.warning(
                "[RADAR VIGILIA SILENCIOSA] Pulando %d perfis dormentes/legados neste ciclo devido a HTTP 429 recente na Steam Web API.",
                len(silent_scan_ids),
            )
        else:
            if uses_web_api:
                time.sleep(0.35)
            silent_presence_map = _call_batch_presence(
                p_client,
                silent_scan_ids,
                max_workers=5,
                pace_delay_sec=0.05,
                stop_on_rate_limit=True,
                skip_xml_enrich_sids=set(silent_scan_ids),
                enrich_free_online_xml=False,
                chunk_pace_sec=0.35,
                max_429_retries=0,
                allow_xml_fallback=False,
            )
            for s_sid, s_pres in silent_presence_map.items():
                if s_sid not in other_presence_map:
                    other_presence_map[s_sid] = s_pres

    # Reativação instantânea: se algum inativo (CoH3 dormente) abriu CoH3 agora na Steam, volta imediatamente ao lobby!
    selected_other_pids: set[int] = {int(r["profile_id"]) for r in selected_others if int(r.get("profile_id", 0) or 0) > 0}
    dormant_online_relic_candidates: list[int] = []
    for drow in dormant_watch:
        dpid = int(drow.get("profile_id", 0) or 0)
        dsid = str(drow.get("steam_id") or "")
        dpres = other_presence_map.get(dsid)
        if not dpres:
            continue
        if dpres.get("steam_alias"):
            if _record_community_alias_update(drow, str(dpres["steam_alias"]), pid=dpid):
                community_dirty = True
        if dpres.get("is_in_coh3"):
            drow["last_match_date"] = now
            drow["last_seen_online_ts"] = now
            dormant_players.pop(str(dpid), None)
            community_players[str(dpid)] = drow
            community_dirty = True
            reactivated_count += 1
            if dpid not in selected_other_pids:
                selected_others.append(drow)
                selected_other_pids.add(dpid)
            logger.info(
                "[RADAR COMUNIDADE BR] Jogador inativo (>%dd) reativado automaticamente ao abrir CoH3: %s (pid=%d).",
                OTHER_BR_ACTIVE_COH3_DAYS,
                drow.get("alias") or dpid,
                dpid,
            )
        elif (
            dpres.get("is_online_steam")
            and not dpres.get("other_game")
            and not dpres.get("is_away")
            and not dpres.get("is_busy")
        ):
            dormant_online_relic_candidates.append(dpid)

    # Promoção instantânea de brasileiros legados (CoH1/CoH2/Grupos Steam BR) que abriram CoH3 agora!
    legacy_in_coh3_sids = [
        lsid
        for lsid in legacy_steam_ids
        if (other_presence_map.get(lsid) or {}).get("is_in_coh3")
    ]
    if legacy_in_coh3_sids and hasattr(r_client, "fetch_profile_stats_by_steam_ids"):
        try:
            promoted_stats = r_client.fetch_profile_stats_by_steam_ids(legacy_in_coh3_sids[:50], pace_delay_sec=0.14)
            promoted_pid_by_steam: dict[str, int] = {}
            for ppid, pst in (promoted_stats or {}).items():
                if not isinstance(pst, dict):
                    continue
                psid = str(pst.get("steam_id") or "").replace("/steam/", "").strip()
                if ppid <= 0 or ppid in excluded_other_br_pids or psid in excluded_other_br_sids or not STEAM_ID64_VALID_RE.fullmatch(psid):
                    continue
                ppres = other_presence_map.get(psid) or {}
                lrec_prev = (hist_doc.get("legacy_br_players") or {}).get(psid) or {}
                p_alias = (
                    str(pst.get("alias") or "").strip()
                    or str(ppres.get("steam_alias") or "").strip()
                    or str(lrec_prev.get("canonical_alias") or "").strip()
                    or f"Jogador {ppid}"
                )
                p_ctry = normalize_flag_country(pst.get("country") or "")
                p_item: dict[str, Any] = {
                    "profile_id": int(ppid),
                    "steam_id": psid,
                    "alias": p_alias,
                    "max_elo": int(pst.get("max_elo", 0) or 0),
                    "last_match_date": max(now, int(pst.get("last_match_date", 0) or 0)),
                    "total_matches": int(pst.get("total_matches", 0) or 0),
                    "last_seen_online_ts": now,
                    "br_source": "legacy_br_coh3_return",
                }
                if p_ctry and p_ctry != "br":
                    p_item["flag_country"] = p_ctry
                dormant_players.pop(str(ppid), None)
                if _merge_player_into_community(
                    community_players,
                    p_item,
                    vet_pids=excluded_other_br_pids,
                    vet_sids=excluded_other_br_sids,
                    min_last_match_date=active_coh3_cutoff,
                    replace_matches=False,
                ):
                    community_dirty = True
                crow_promoted = community_players.get(str(ppid))
                if crow_promoted is not None and int(ppid) not in selected_other_pids:
                    selected_others.append(crow_promoted)
                    selected_other_pids.add(int(ppid))
                promoted_pid_by_steam[psid] = int(ppid)
                reactivated_count += 1
                logger.info(
                    "[RADAR COMUNIDADE BR] Veterano legado CoH1/CoH2/Grupo BR abriu CoH3 e foi promovido ao lobby: %s (pid=%d).",
                    p_alias,
                    int(ppid),
                )
            if promoted_pid_by_steam:
                if promote_legacy_br_to_coh3(hist_doc, pid_by_steam=promoted_pid_by_steam):
                    hist_dirty = True
        except Exception as exc:
            logger.debug("Falha transitória ao promover legado BR no CoH3: %s", redact_secrets(exc))

    # Atualiza last_seen_online_ts (30 min), last_seen_ingame_ts (XML/Web API), cache 24h de jogos ocultos e mudanças de nick Steam
    other_known_ingame_sids: set[str] = set()
    other_known_ingame_webapi_sids: set[str] = set()
    for row in selected_others:
        rpid = int(row.get("profile_id", 0) or 0)
        sid = str(row.get("steam_id") or "")
        pres = other_presence_map.get(sid)
        if pres and pres.get("steam_alias"):
            if _record_community_alias_update(row, str(pres["steam_alias"]), pid=rpid):
                community_dirty = True
        pres_av = str((pres or {}).get("avatar_url") or "").strip()
        if pres_av.startswith("https://") and len(pres_av) <= 256 and row.get("avatar_url") != pres_av:
            row["avatar_url"] = pres_av
            community_dirty = True
        if pres and (pres.get("is_in_coh3") or pres.get("is_online_steam")):
            prev_seen = int(row.get("last_seen_online_ts", 0) or 0)
            if (now - prev_seen) >= 1800:
                row["last_seen_online_ts"] = now
                community_dirty = True
        if pres and pres.get("ok") and str(pres.get("source") or "xml").strip().lower() == "web_api" and pres.get("privacy_state") == "public":
            if pres.get("game_details_checked") is False:
                gd_ts = int(row.get("steam_gd_checked_ts", 0) or 0)
                if gd_ts > 0 and (now - gd_ts) <= STEAM_GD_CACHE_TTL_SEC and "steam_games_hidden" in row:
                    _apply_cached_steam_game_details(pres, bool(row.get("steam_games_hidden")))
            elif not pres.get("is_in_coh3") and not str(pres.get("other_game") or "").strip():
                is_hidden = not bool(pres.get("has_public_game_details", True))
                prev_gd_ts = int(row.get("steam_gd_checked_ts", 0) or 0)
                if row.get("steam_games_hidden") != is_hidden or (now - prev_gd_ts) >= STEAM_GD_CACHE_TTL_SEC:
                    row["steam_games_hidden"] = is_hidden
                    row["steam_gd_checked_ts"] = now
                    community_dirty = True

        if pres and (pres.get("is_in_coh3") or str(pres.get("other_game") or "").strip()):
            src = str(pres.get("source") or "xml").strip().lower()
            if src == "web_api":
                prev_ig = int(row.get("last_seen_ingame_webapi_ts", 0) or 0)
                if (now - prev_ig) >= STEAM_INGAME_VISIBLE_REFRESH_SEC:
                    row["last_seen_ingame_webapi_ts"] = now
                    community_dirty = True
                if sid:
                    other_known_ingame_webapi_sids.add(sid)
            else:
                prev_ig = int(row.get("last_seen_ingame_ts", 0) or 0)
                if (now - prev_ig) >= STEAM_INGAME_VISIBLE_REFRESH_SEC:
                    row["last_seen_ingame_ts"] = now
                    community_dirty = True
                if sid:
                    other_known_ingame_sids.add(sid)
        else:
            prev_ig = int(row.get("last_seen_ingame_ts", 0) or 0)
            if sid and prev_ig > 0 and (now - prev_ig) <= STEAM_INGAME_VISIBLE_TTL_SEC:
                other_known_ingame_sids.add(sid)
            prev_ig_webapi = int(row.get("last_seen_ingame_webapi_ts", 0) or 0)
            if sid and prev_ig_webapi > 0 and (now - prev_ig_webapi) <= STEAM_INGAME_VISIBLE_TTL_SEC:
                other_known_ingame_webapi_sids.add(sid)

    known_ingame_visible_sids: set[str] = vet_known_ingame_sids | other_known_ingame_sids
    known_ingame_visible_webapi_sids: set[str] = vet_known_ingame_webapi_sids | other_known_ingame_webapi_sids

    # Detecção via Relic `getPersonalStat` em lote para "Outros Brasileiros":
    # 1) Prioridade máxima: contas ONLINE livres na Steam com detalhes de jogos ocultos (para promover a `in_coh3`!).
    # 2) Demais contas ONLINE livres na Steam (cobre atraso de cache XML <= 5 min).
    # 3) Contas OFFLINE / Steam privada (detecta invisíveis ativos nos últimos 35 min).
    # 4) Até 20 dormentes (16..90d) que estão ONLINE livres agora (reativa na hora quem joga com jogos ocultos!).
    other_latest_matches: dict[int, dict[str, Any]] = dict(br_participant_matches)
    other_elo_by_pid: dict[int, int] = {
        int(r["profile_id"]): int(r.get("max_elo", 0) or 0) for r in selected_others if int(r.get("max_elo", 0) or 0) > 0
    }
    inv_cutoff = now - OTHER_BR_INVISIBLE_MATCH_WINDOW_SEC
    online_hidden_candidates: list[int] = []
    online_public_candidates: list[int] = []
    offline_candidates: list[int] = []
    for r in selected_others:
        if int(r.get("last_match_date", 0) or 0) < inv_cutoff:
            continue
        rpid = int(r["profile_id"])
        pres = other_presence_map.get(str(r.get("steam_id") or "")) or {}
        if pres.get("is_in_coh3"):
            continue
        if pres.get("is_online_steam"):
            if pres.get("other_game") or pres.get("is_away") or pres.get("is_snooze") or pres.get("is_busy"):
                continue
            if (
                steam_presence_hides_coh3_game(
                    pres,
                    known_ingame_visible_sids=known_ingame_visible_sids,
                    known_ingame_visible_webapi_sids=known_ingame_visible_webapi_sids,
                )
                or str(pres.get("online_state") or "").lower() == "in-game"
            ):
                online_hidden_candidates.append(rpid)
            else:
                online_public_candidates.append(rpid)
        else:
            offline_candidates.append(rpid)

    invisible_candidates = (
        online_hidden_candidates + online_public_candidates + offline_candidates
    )[:MAX_OTHER_BR_RELIC_INVISIBLE_CHECK]
    dormant_relic_slice = [
        pid for pid in dormant_online_relic_candidates if pid not in set(invisible_candidates)
    ][:MAX_OTHER_BR_DORMANT_RELIC_RECHECK]
    dormant_relic_set = set(dormant_relic_slice)
    relic_batch_pids = invisible_candidates + dormant_relic_slice

    if relic_batch_pids and hasattr(r_client, "fetch_profile_stats_batch"):
        recent_cutoff_sec = RECENT_RELIC_WINDOW_MINUTES * 60
        try:
            other_stats = r_client.fetch_profile_stats_batch(relic_batch_pids, pace_delay_sec=0.22)
            for pid, st in other_stats.items():
                lmd = int(st.get("last_match_date", 0) or 0)
                elo = int(st.get("max_elo", 0) or 0)
                t_matches = max(0, int(st.get("total_matches", 0) or 0))
                if pid in dormant_relic_set and str(pid) in dormant_players:
                    if lmd < active_coh3_cutoff:
                        continue
                    drow = dormant_players.pop(str(pid))
                    drow["last_match_date"] = max(int(drow.get("last_match_date", 0) or 0), lmd)
                    drow["last_seen_online_ts"] = now
                    if elo > int(drow.get("max_elo", 0) or 0):
                        drow["max_elo"] = elo
                    if t_matches > int(drow.get("total_matches", 0) or 0):
                        drow["total_matches"] = t_matches
                    al = str(st.get("alias") or "").strip()
                    if al:
                        _record_community_alias_update(drow, al, pid=pid)
                    dsid = str(drow.get("steam_id") or "")
                    dpres = other_presence_map.get(dsid)
                    if dpres and dpres.get("steam_alias"):
                        _record_community_alias_update(drow, str(dpres["steam_alias"]), pid=pid)
                    if dpres and dpres.get("ok") and str(dpres.get("source") or "xml").strip().lower() == "web_api" and dpres.get("privacy_state") == "public":
                        if dpres.get("game_details_checked") is False:
                            gd_ts = int(drow.get("steam_gd_checked_ts", 0) or 0)
                            if gd_ts > 0 and (now - gd_ts) <= STEAM_GD_CACHE_TTL_SEC and "steam_games_hidden" in drow:
                                _apply_cached_steam_game_details(dpres, bool(drow.get("steam_games_hidden")))
                    prev_ig_webapi = int(drow.get("last_seen_ingame_webapi_ts", 0) or 0)
                    if dsid and prev_ig_webapi > 0 and (now - prev_ig_webapi) <= STEAM_INGAME_VISIBLE_TTL_SEC:
                        known_ingame_visible_webapi_sids.add(dsid)
                    community_players[str(pid)] = drow
                    community_dirty = True
                    reactivated_count += 1
                    if pid not in selected_other_pids:
                        selected_others.append(drow)
                        selected_other_pids.add(pid)
                    if elo > other_elo_by_pid.get(pid, 0):
                        other_elo_by_pid[pid] = elo
                    if (now - lmd) <= recent_cutoff_sec:
                        prev_m = other_latest_matches.get(pid)
                        if prev_m is None or lmd > int(prev_m.get("completion_time", 0)):
                            other_latest_matches[pid] = {
                                "profile_id": pid,
                                "match_id": 0,
                                "completion_time": lmd,
                                "mode": str(st.get("last_match_mode") or "Partida"),
                            }
                    logger.info(
                        "[RADAR COMUNIDADE BR] Jogador inativo (>%dd) reativado automaticamente por nova partida CoH3 na Relic: %s (pid=%d).",
                        OTHER_BR_ACTIVE_COH3_DAYS,
                        drow.get("alias") or pid,
                        pid,
                    )
                    continue

                if elo > other_elo_by_pid.get(pid, 0):
                    other_elo_by_pid[pid] = elo
                if lmd > 0 and (now - lmd) <= recent_cutoff_sec:
                    prev_m = other_latest_matches.get(pid)
                    if prev_m is None or lmd > int(prev_m.get("completion_time", 0)):
                        other_latest_matches[pid] = {
                            "profile_id": pid,
                            "match_id": 0,
                            "completion_time": lmd,
                            "mode": str(st.get("last_match_mode") or "Partida"),
                        }
                crow = community_players.get(str(pid))
                if crow is not None:
                    if elo > int(crow.get("max_elo", 0) or 0):
                        crow["max_elo"] = elo
                        community_dirty = True
                    if lmd > int(crow.get("last_match_date", 0) or 0):
                        crow["last_match_date"] = lmd
                        community_dirty = True
                    if t_matches > int(crow.get("total_matches", 0) or 0):
                        crow["total_matches"] = t_matches
                        community_dirty = True
                    al = str(st.get("alias") or "").strip()
                    if al and _record_community_alias_update(crow, al, pid=pid):
                        community_dirty = True
        except Exception as exc:
            logger.debug("Falha transitória ao checar invisíveis de Outros Brasileiros: %s", redact_secrets(exc))

    # `getPersonalStat` enxerga apenas partidas ranqueadas (1v1-4v4) e ignora Customizadas / vs IA.
    # Para contas ONLINE livres com detalhes de jogos ocultos na Steam ainda sem partida recente,
    # consulta `getRecentMatchHistoryByProfileId` (priorizando quem jogou mais recentemente).
    recent_cutoff_sec = RECENT_RELIC_WINDOW_MINUTES * 60
    unmatched_hidden_online = [
        pid
        for pid in online_hidden_candidates
        if not (
            pid in other_latest_matches
            and (now - int(other_latest_matches[pid].get("completion_time", 0) or 0)) <= recent_cutoff_sec
        )
    ]
    if unmatched_hidden_online and hasattr(r_client, "fetch_latest_matches_batch"):
        unmatched_hidden_online.sort(
            key=lambda p: (
                -int((community_players.get(str(p)) or {}).get("last_match_date", 0) or 0),
                -int((community_players.get(str(p)) or {}).get("total_matches", 0) or 0),
                p,
            )
        )
        try:
            hist_matches = _call_latest_matches_batch(
                r_client,
                unmatched_hidden_online[:MAX_OTHER_BR_RECENT_HISTORY_CHECK],
                max_workers=3,
            )
            for pid, m in hist_matches.items():
                ct = int(m.get("completion_time", 0) or 0)
                if ct <= 0:
                    continue
                if (now - ct) <= recent_cutoff_sec:
                    prev_m = other_latest_matches.get(pid)
                    if prev_m is None or ct > int(prev_m.get("completion_time", 0)):
                        other_latest_matches[pid] = m
                crow = community_players.get(str(pid))
                if crow is not None and ct > int(crow.get("last_match_date", 0) or 0):
                    crow["last_match_date"] = ct
                    community_dirty = True
        except Exception as exc:
            logger.debug("Falha transitória ao checar histórico Custom/IA de Outros Brasileiros: %s", redact_secrets(exc))

    if _trim_dormant_players_dict(dormant_players, max_entries=MAX_OTHER_BR_DORMANT_CACHE):
        community_dirty = True

    community_cache["players"] = community_players
    community_cache["dormant_players"] = dormant_players
    if confirmed_foreign_pids or confirmed_foreign_sids:
        if prune_confirmed_foreign_from_community(
            community_cache,
            confirmed_foreign_pids,
            confirmed_foreign_sids,
        ) > 0:
            community_dirty = True

    if community_dirty:
        save_community_cache(comm_path, community_cache)

    avatar_cache_raw = state.get("avatar_url_cache")
    avatar_cache: dict[str, dict[str, Any]] = {}
    avatar_cache_changed = False
    if isinstance(avatar_cache_raw, dict):
        for k_sid, rec in avatar_cache_raw.items():
            if (
                STEAM_ID64_VALID_RE.fullmatch(str(k_sid))
                and isinstance(rec, dict)
                and str(rec.get("url") or "").startswith("https://")
                and (now - int(rec.get("ts", 0) or 0)) <= AVATAR_CACHE_TTL_SEC
            ):
                avatar_cache[str(k_sid)] = {"url": str(rec["url"])[:256], "ts": int(rec.get("ts", 0) or 0)}
            else:
                avatar_cache_changed = True
    for pmap in (vet_presence_map, mon_presence_map):
        for sid, pres in pmap.items():
            if not isinstance(pres, dict) or not STEAM_ID64_VALID_RE.fullmatch(str(sid)):
                continue
            av_u = str(pres.get("avatar_url") or "").strip()
            if av_u.startswith("https://") and len(av_u) <= 256:
                prev_av = avatar_cache.get(sid)
                if prev_av is None or prev_av["url"] != av_u or (now - prev_av["ts"]) >= 86400:
                    avatar_cache[sid] = {"url": av_u, "ts": now}
                    avatar_cache_changed = True
    if len(avatar_cache) > MAX_AVATAR_CACHE_ENTRIES:
        sorted_av = sorted(avatar_cache.items(), key=lambda kv: -int(kv[1].get("ts", 0)))[:MAX_AVATAR_CACHE_ENTRIES]
        avatar_cache = dict(sorted_av)
        avatar_cache_changed = True
    if avatar_cache_changed:
        state["avatar_url_cache"] = avatar_cache
        state_dirty = True
    avatar_url_by_steam: dict[str, str] = {sid: rec["url"] for sid, rec in avatar_cache.items()}

    snapshot = build_lobby_radar_snapshot(
        custom_players=vet_roster,
        presence_by_steam=vet_presence_map,
        latest_matches_by_pid=vet_latest_matches,
        elo_by_pid=vet_elo_by_pid,
        now_ts=now,
        recent_relic_minutes=RECENT_RELIC_WINDOW_MINUTES,
        monitored_br_players=mon_roster,
        monitored_presence_by_steam=mon_presence_map,
        monitored_latest_matches_by_pid=mon_latest_matches,
        monitored_elo_by_pid=mon_elo_by_pid,
        other_br_players=selected_others,
        other_presence_by_steam=other_presence_map,
        other_latest_matches_by_pid=other_latest_matches,
        other_elo_by_pid=other_elo_by_pid,
        other_br_total_catalog=len(community_players),
        other_br_active_days=OTHER_BR_ACTIVE_COH3_DAYS,
        known_ingame_visible_sids=known_ingame_visible_sids,
        known_ingame_visible_webapi_sids=known_ingame_visible_webapi_sids,
        alias_history_by_pid=hist_players_map,
        verified_foreign_status_by_pid=verified_foreign_status_map,
        avatar_url_by_steam=avatar_url_by_steam,
    )
    vet_bucket = snapshot["veteranos"]
    mon_bucket = snapshot["monitorados"]
    oth_bucket = snapshot["outros_brasileiros"]

    try:
        export_live_presence_json(state_path.parent / "live_presence_br.json", snapshot, now)
    except Exception as exc:
        logger.warning("Exportação de live_presence_br.json ignorada: %s", redact_secrets(exc))

    summary["in_coh3"] = len(vet_bucket["in_coh3"])
    summary["online_steam"] = len(vet_bucket["online_steam"])
    summary["recent_relic"] = len(vet_bucket["recent_relic"])
    summary["monitorados_in_coh3"] = len(mon_bucket["in_coh3"])
    summary["monitorados_online_steam"] = len(mon_bucket["online_steam"])
    summary["monitorados_recent_relic"] = len(mon_bucket["recent_relic"])
    summary["monitorados_total"] = len(mon_roster)
    summary["other_br_in_coh3"] = len(oth_bucket["in_coh3"])
    summary["other_br_online_steam"] = len(oth_bucket["online_steam"])
    summary["other_br_recent_relic"] = len(oth_bucket["recent_relic"])
    summary["other_br_catalog_total"] = len(community_players)
    summary["other_br_dormant_total"] = len(dormant_players)
    summary["other_br_dormant_monitored"] = len(dormant_watch)
    summary["legacy_br_monitored"] = len(legacy_watch)
    summary["total_br_monitored"] = (
        len(vet_roster) + len(mon_roster) + len(community_players) + len(dormant_players) + len(legacy_watch)
    )
    summary["other_br_reactivated"] = reactivated_count

    digest = compute_lobby_state_digest(snapshot)
    prev_digest = str(state.get("last_digest") or "")

    should_patch_panel = (
        force
        or not has_complete_panel_pair
        or digest != prev_digest
        or (now - last_sync_ts) >= PANEL_HEARTBEAT_REFRESH_SEC
    )

    initial_panel_ids: frozenset[str] = frozenset(panel_ids)
    if should_patch_panel:
        prev_panel_ids = list(panel_ids)
        new_panel_ids = discord.upsert_lobby_radar_messages(snapshot, existing_message_ids=prev_panel_ids)
        if len(new_panel_ids) >= 4:
            panel_ids = list(new_panel_ids)
            state["panel_message_ids"] = panel_ids
            state["panel_message_id"] = panel_ids[0]
            state["panel_monitorados_message_id"] = panel_ids[1]
            state["panel_outros_message_id"] = panel_ids[2]
            state["panel_links_message_id"] = panel_ids[3]
            state["layout_version"] = PANEL_LAYOUT_VERSION
            state["last_digest"] = digest
            state["last_steam_fast_sig"] = fast_sig
            state["last_sync_ts"] = now
            state_dirty = True
            summary["panel_updated"] = True
            logger.info(
                "[RADAR LOBBY] Painel 4-mensagens publicado (Card Veteranos ID %s + Card Monitorados ID %s + Card Outros BR ID %s + Links ID %s | "
                "anteriores removidos: %s | Veteranos: %d CoH3 / %d Steam / %d Inv | Monitorados [%d]: %d CoH3 / %d Steam / %d Inv | "
                "Outros BR ativos [%d/%d]: %d CoH3 / %d Steam / %d Inv | "
                "Vigília silenciosa: %d dormentes CoH3 + %d legados CoH1/CoH2 = %d BRs monitorados).",
                panel_ids[0],
                panel_ids[1],
                panel_ids[2],
                panel_ids[3],
                ", ".join(prev_panel_ids) if prev_panel_ids else "nenhum",
                summary["in_coh3"],
                summary["online_steam"],
                summary["recent_relic"],
                summary["monitorados_total"],
                summary["monitorados_in_coh3"],
                summary["monitorados_online_steam"],
                summary["monitorados_recent_relic"],
                len(selected_others),
                len(community_players),
                summary["other_br_in_coh3"],
                summary["other_br_online_steam"],
                summary["other_br_recent_relic"],
                summary["other_br_dormant_monitored"],
                summary["legacy_br_monitored"],
                summary["total_br_monitored"],
            )
    else:
        if fast_sig != prev_fast_sig:
            state["last_steam_fast_sig"] = fast_sig
            state_dirty = True

    all_protected_panel_ids: frozenset[str] = frozenset(panel_ids) | initial_panel_ids

    # 5. Aviso curto vivo (no máx. 1 mensagem: atualizada em tempo real via PATCH; limpa ao encerrar ou após 2h)
    curr_coh3_pids = sorted(int(p["profile_id"]) for p in vet_bucket["in_coh3"])
    prev_alert_pids = {int(x) for x in (state.get("last_alert_coh3_pids") or []) if int(x) > 0}
    last_alert_ts = int(state.get("last_alert_ts", 0) or 0)
    cooldown_sec = max(15, int(alert_cooldown_minutes)) * 60
    min_alert_cnt = max(1, int(alert_min_in_coh3))
    has_new_entrant = any(pid not in prev_alert_pids for pid in curr_coh3_pids)

    if len(curr_coh3_pids) == 0:
        if prev_alert_pids:
            state["last_alert_coh3_pids"] = []
            state_dirty = True
    else:
        still_present = sorted(pid for pid in prev_alert_pids if pid in curr_coh3_pids)
        if still_present != sorted(prev_alert_pids):
            state["last_alert_coh3_pids"] = still_present
            state_dirty = True

    if len(curr_coh3_pids) < min_alert_cnt:
        # Movimento encerrou: remove imediatamente eventuais avisos antigos para não ficarem congelados no topo
        if state.get("active_alerts"):
            kept_after_clear: list[dict[str, Any]] = []
            for old_item in list(state["active_alerts"]):
                old_mid = str(old_item.get("message_id") or "").strip()
                if not old_mid:
                    state_dirty = True
                    continue
                if old_mid in all_protected_panel_ids:
                    kept_after_clear.append(old_item)
                    continue
                try:
                    if discord.delete_message(old_mid, protected_message_ids=all_protected_panel_ids):
                        summary["alerts_pruned"] += 1
                        state_dirty = True
                    else:
                        kept_after_clear.append(old_item)
                except Exception as exc:
                    logger.warning("Falha transitória ao remover aviso curto encerrado (%s): %s", old_mid, redact_secrets(exc))
                    kept_after_clear.append(old_item)
            state["active_alerts"] = kept_after_clear
    elif has_new_entrant and (now - last_alert_ts) >= cooldown_sec:
        prev_alerts = list(state.get("active_alerts") or [])
        alert_id = discord.send_lobby_alert_message(snapshot, retention_hours=alert_cleanup_hours)
        if alert_id:
            protected_with_new = all_protected_panel_ids | {alert_id}
            for old_item in prev_alerts:
                old_mid = str(old_item.get("message_id") or "").strip()
                if not old_mid or old_mid in protected_with_new:
                    continue
                try:
                    if discord.delete_message(old_mid, protected_message_ids=protected_with_new):
                        summary["alerts_pruned"] += 1
                except Exception as exc:
                    logger.warning("Falha transitória ao substituir aviso curto anterior (%s): %s", old_mid, redact_secrets(exc))
            state["active_alerts"] = [{"message_id": alert_id, "sent_at": now}]
            state["last_alert_ts"] = now
            state["last_alert_coh3_pids"] = curr_coh3_pids
            state_dirty = True
            summary["alert_sent"] = True
            logger.info(
                "[RADAR LOBBY] Aviso curto enviado (ID %s | %d Veteranos no CoH3 | limpeza em %dh).",
                alert_id,
                len(curr_coh3_pids),
                alert_cleanup_hours,
            )
    elif state.get("active_alerts") and should_patch_panel and hasattr(discord, "update_lobby_alert_message"):
        # Mantém o único aviso curto ativo sincronizado via PATCH silencioso com o horário e jogadores atuais
        cur_alert = state["active_alerts"][-1]
        cur_alert_id = str(cur_alert.get("message_id") or "").strip()
        if cur_alert_id and cur_alert_id not in all_protected_panel_ids:
            try:
                updated_ok = discord.update_lobby_alert_message(
                    cur_alert_id,
                    snapshot,
                    retention_hours=alert_cleanup_hours,
                )
                if not updated_ok:
                    state["active_alerts"] = []
                    state_dirty = True
                elif curr_coh3_pids != sorted(prev_alert_pids):
                    state["last_alert_coh3_pids"] = curr_coh3_pids
                    state_dirty = True
            except Exception as exc:
                logger.warning(
                    "Falha transitória ao atualizar aviso curto ativo (%s): %s",
                    cur_alert_id,
                    redact_secrets(exc),
                )

    # 6. Histórico persistente passivo de nicks (sem chamadas extras de rede; só grava se houver mudança real ou refresh 24h)
    try:
        if ingest_local_database(
            hist_doc,
            roster_rows=vet_roster,
            manual_other_rows=mon_roster,
            community_cache={"players": community_players, "dormant_players": dormant_players},
            now_ts=now,
            min_ts_refresh_sec=PASSIVE_ALIAS_HISTORY_TS_REFRESH_SEC,
        ):
            hist_dirty = True
        pid_by_steam: dict[str, int] = {}
        for row in vet_roster + mon_roster:
            pid_i = int(row.get("profile_id", 0) or 0)
            sid_s = str(row.get("steam_id") or "").replace("/steam/", "").strip()
            if pid_i > 0 and STEAM_ID64_VALID_RE.fullmatch(sid_s) and sid_s not in pid_by_steam:
                pid_by_steam[sid_s] = pid_i
        for pool in (community_players, dormant_players):
            for row in pool.values():
                if not isinstance(row, dict):
                    continue
                pid_i = int(row.get("profile_id", 0) or 0)
                sid_s = str(row.get("steam_id") or "").replace("/steam/", "").strip()
                if pid_i > 0 and STEAM_ID64_VALID_RE.fullmatch(sid_s) and sid_s not in pid_by_steam:
                    pid_by_steam[sid_s] = pid_i
        merged_live_pres = dict(vet_presence_map)
        merged_live_pres.update(mon_presence_map)
        merged_live_pres.update(other_presence_map)
        if ingest_steam_presence(
            hist_doc,
            merged_live_pres,
            pid_by_steam=pid_by_steam,
            now_ts=now,
            min_ts_refresh_sec=PASSIVE_ALIAS_HISTORY_TS_REFRESH_SEC,
        ):
            hist_dirty = True
        if hist_dirty:
            save_alias_history(hist_path, hist_doc, now_ts=now)
    except Exception as exc:
        logger.debug("Atualização passiva de alias_history.json ignorada: %s", redact_secrets(exc))

    # 6B. Captura passiva ao vivo de Steam Family Sharing (`IsPlayingSharedGame`) para contas jogando CoH3 agora
    if getattr(p_client, "uses_web_api", False) and hasattr(p_client, "fetch_live_shared_lender"):
        try:
            shared_hits = state.get("shared_lender_hits")
            if not isinstance(shared_hits, dict):
                shared_hits = {}
            live_in_coh3_sids: list[tuple[str, str]] = []
            for pres_map in (mon_presence_map, other_presence_map, vet_presence_map):
                for sid_k, pres_v in (pres_map or {}).items():
                    if not isinstance(pres_v, dict) or not pres_v.get("is_in_coh3"):
                        continue
                    if not STEAM_ID64_VALID_RE.fullmatch(str(sid_k)):
                        continue
                    prev_hit = shared_hits.get(sid_k)
                    if isinstance(prev_hit, dict) and str(prev_hit.get("lender_steam_id") or ""):
                        continue
                    live_in_coh3_sids.append((str(sid_k), str(pres_v.get("steam_alias") or "")[:40]))
            probed_shared = 0
            for b_sid, b_alias in live_in_coh3_sids[:6]:
                lender_sid = p_client.fetch_live_shared_lender(b_sid)
                probed_shared += 1
                if lender_sid and STEAM_ID64_VALID_RE.fullmatch(lender_sid) and lender_sid != b_sid:
                    shared_hits[b_sid] = {
                        "lender_steam_id": lender_sid,
                        "detected_at": now,
                        "borrower_alias": b_alias,
                    }
                    # Mantém no máximo 200 registros mais recentes em state.json
                    if len(shared_hits) > 200:
                        trimmed = sorted(
                            shared_hits.items(),
                            key=lambda kv: int((kv[1] or {}).get("detected_at", 0) or 0),
                            reverse=True,
                        )[:200]
                        shared_hits = dict(trimmed)
                    state["shared_lender_hits"] = shared_hits
                    state_dirty = True
                    logger.info(
                        "[FAMILY SHARING] Cópia de CoH3 emprestada detectada ao vivo: %s (%s) <- dono Steam %s.",
                        b_alias or b_sid,
                        b_sid,
                        lender_sid,
                    )
                if probed_shared < len(live_in_coh3_sids[:6]):
                    time.sleep(0.05)
        except Exception as exc:
            logger.debug("[FAMILY SHARING] Falha transitória na sonda ao vivo: %s", redact_secrets(exc))

    if state_dirty:
        save_state(state_path, state)

    return summary


MAX_SAFE_LOOP_CYCLES = 24
MIN_SAFE_LOOP_INTERVAL_SEC = 60
MAX_SAFE_LOOP_INTERVAL_SEC = 900
DEFAULT_GIT_CHECKPOINT_INTERVAL_SEC = 6 * 3600  # Backup periódico na main a cada 6h (intermediários via Actions Cache)
GIT_CHECKPOINT_SKIP_EXIT_CODE = 10


def _extract_fast_sig_coh3_steam_ids(state: dict[str, Any]) -> set[str]:
    """Extrai SteamID64 dos Veteranos em CoH3 presentes em `last_steam_fast_sig` (formato atual aninhado e legado, sem `eval`)."""
    import ast

    raw = state.get("last_steam_fast_sig")
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 131_072:
        return set()
    try:
        parsed = ast.literal_eval(raw)
    except Exception:
        return set()
    if not isinstance(parsed, (list, tuple)) or not parsed:
        return set()
    first = parsed[0]
    if isinstance(first, str) and 2 <= len(first) <= 65_536:
        try:
            inner = ast.literal_eval(first)
        except Exception:
            return set()
        if isinstance(inner, (list, tuple)) and inner and isinstance(inner[0], (list, tuple)):
            in_coh3 = inner[0]
        else:
            return set()
    elif isinstance(first, (list, tuple)):
        in_coh3 = first
    else:
        return set()

    out: set[str] = set()
    for item in in_coh3:
        if isinstance(item, str):
            sid = item.strip()
        elif isinstance(item, (list, tuple)) and item:
            sid = str(item[0] or "").strip()
        else:
            continue
        if STEAM_ID64_VALID_RE.fullmatch(sid):
            out.add(sid)
    return out


def merge_radar_state_dicts(git_state: dict[str, Any], cached_state: dict[str, Any]) -> dict[str, Any]:
    """Mescla monotonicamente `state.json` do git e do Actions Cache preservando o sync mais novo e IDs do painel."""
    if not isinstance(git_state, dict):
        git_state = {}
    if not isinstance(cached_state, dict):
        cached_state = {}
    if not cached_state:
        return dict(git_state)
    if not git_state:
        return dict(cached_state)

    git_ts = int(git_state.get("last_sync_ts", 0) or 0)
    cache_ts = int(cached_state.get("last_sync_ts", 0) or 0)
    newer, older = (cached_state, git_state) if cache_ts >= git_ts else (git_state, cached_state)
    merged: dict[str, Any] = dict(newer)

    # Nunca perde os IDs do painel Discord caso um lado esteja vazio
    if not _extract_panel_message_ids(merged) and _extract_panel_message_ids(older):
        for key in (
            "panel_message_ids",
            "panel_message_id",
            "panel_monitorados_message_id",
            "panel_outros_message_id",
            "panel_links_message_id",
        ):
            if older.get(key):
                merged[key] = older[key]

    # Mescla cache de SteamIDs dos Veteranos sem descartar resoluções conhecidas
    merged_vsc: dict[str, str] = {}
    for src in (older.get("veteranos_steam_cache"), newer.get("veteranos_steam_cache")):
        if isinstance(src, dict):
            for k, v in src.items():
                ks, vs = str(k).strip(), str(v or "").strip()
                if ks.isdigit() and STEAM_ID64_VALID_RE.fullmatch(vs):
                    merged_vsc[ks] = vs
    if merged_vsc:
        merged["veteranos_steam_cache"] = merged_vsc

    return merged


def merge_community_cache_dicts(git_comm: dict[str, Any], cached_comm: dict[str, Any]) -> dict[str, Any]:
    """Mescla monotonicamente `br_community.json` preservando descobertas concorrentes (`deep_br_discovery`) e telemetria mais nova."""
    if not isinstance(git_comm, dict) or not isinstance(git_comm.get("players"), dict):
        git_comm = {"schema_version": COMMUNITY_SCHEMA_VERSION, "updated_at": 0, "players": {}, "dormant_players": {}}
    if not isinstance(cached_comm, dict) or not isinstance(cached_comm.get("players"), dict):
        return dict(git_comm)

    git_upd = int(git_comm.get("updated_at", 0) or 0)
    cache_upd = int(cached_comm.get("updated_at", 0) or 0)
    git_deep = int(git_comm.get("deep_discovery_at", 0) or 0)
    cache_deep = int(cached_comm.get("deep_discovery_at", 0) or 0)

    newer, older = (cached_comm, git_comm) if max(cache_upd, cache_deep) >= max(git_upd, git_deep) else (git_comm, cached_comm)
    merged: dict[str, Any] = dict(newer)
    merged["schema_version"] = max(int(git_comm.get("schema_version", 0) or 0), int(cached_comm.get("schema_version", 0) or 0), COMMUNITY_SCHEMA_VERSION)
    merged["updated_at"] = max(git_upd, cache_upd)
    if max(git_deep, cache_deep) > 0:
        merged["deep_discovery_at"] = max(git_deep, cache_deep)

    def _merge_player_rec(older_rec: dict[str, Any], newer_rec: dict[str, Any]) -> dict[str, Any]:
        merged_rec: dict[str, Any] = dict(older_rec)
        for fk, fv in newer_rec.items():
            if fv is not None and fv != "":
                merged_rec[fk] = fv
        for num_k in (
            "last_match_date",
            "last_seen_online_ts",
            "last_seen_ingame_ts",
            "last_seen_ingame_webapi_ts",
            "last_seen_ts",
            "steam_gd_checked_ts",
            "max_elo",
            "total_matches",
            "br_teammate_count",
            "region_id",
        ):
            if num_k in older_rec or num_k in newer_rec:
                try:
                    ov = int(older_rec.get(num_k, 0) or 0)
                except (TypeError, ValueError):
                    ov = 0
                try:
                    nv = int(newer_rec.get(num_k, 0) or 0)
                except (TypeError, ValueError):
                    nv = 0
                merged_rec[num_k] = max(ov, nv)
        if older_rec.get("in_br_arranged_team") or newer_rec.get("in_br_arranged_team"):
            merged_rec["in_br_arranged_team"] = True
        return merged_rec

    def _merge_player_map(base_map: Any, extra_map: Any) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for src in (extra_map, base_map):
            if not isinstance(src, dict):
                continue
            for pid_key, rec in src.items():
                if not isinstance(rec, dict):
                    continue
                pk = str(pid_key).strip()
                if not pk:
                    continue
                if pk not in out:
                    out[pk] = dict(rec)
                else:
                    out[pk] = _merge_player_rec(out[pk], rec)
        return out

    merged_players = _merge_player_map(newer.get("players"), older.get("players"))
    merged_dormant = _merge_player_map(newer.get("dormant_players"), older.get("dormant_players"))
    for active_pk in list(merged_players.keys()):
        merged_dormant.pop(active_pk, None)

    merged["players"] = merged_players
    merged["dormant_players"] = merged_dormant
    return merged


def merge_alias_history_dicts(git_ah: dict[str, Any], cached_ah: dict[str, Any]) -> dict[str, Any]:
    """Mescla monotonicamente `alias_history.json` preservando a união de jogadores e histórico de aliases."""
    if not isinstance(git_ah, dict):
        git_ah = {}
    if not isinstance(cached_ah, dict):
        return dict(git_ah)
    if not cached_ah.get("players") and not cached_ah.get("legacy_br_players"):
        return dict(git_ah)
    if not git_ah.get("players") and not git_ah.get("legacy_br_players"):
        return dict(cached_ah)

    git_upd = int(git_ah.get("updated_at", 0) or 0)
    cache_upd = int(cached_ah.get("updated_at", 0) or 0)
    newer, older = (cached_ah, git_ah) if cache_upd >= git_upd else (git_ah, cached_ah)
    merged: dict[str, Any] = dict(newer)
    merged["updated_at"] = max(git_upd, cache_upd)

    for section in ("players", "legacy_br_players"):
        new_sec = newer.get(section)
        old_sec = older.get(section)
        if not isinstance(new_sec, dict) and not isinstance(old_sec, dict):
            continue
        sec_out: dict[str, Any] = {}
        if isinstance(old_sec, dict):
            for k, v in old_sec.items():
                if isinstance(v, dict):
                    sec_out[str(k)] = dict(v)
        if isinstance(new_sec, dict):
            for k, v in new_sec.items():
                ks = str(k)
                if not isinstance(v, dict):
                    continue
                if ks not in sec_out:
                    sec_out[ks] = dict(v)
                    continue
                prev = sec_out[ks]
                if prev == v:
                    continue
                comb = dict(v)
                # Preserva a união de observações de aliases por nome normalizado (mesma ordem cronológica de alias_history.py)
                by_alias: dict[str, dict[str, Any]] = {}
                for src_list in (prev.get("aliases"), v.get("aliases")):
                    if not isinstance(src_list, list):
                        continue
                    for entry in src_list:
                        if not isinstance(entry, dict):
                            continue
                        al = str(entry.get("alias") or "").strip()
                        if not al:
                            continue
                        ak = al.casefold()
                        if ak not in by_alias:
                            by_alias[ak] = dict(entry)
                        else:
                            cur = by_alias[ak]
                            f1, f2 = int(cur.get("first_seen", 0) or 0), int(entry.get("first_seen", 0) or 0)
                            cur["first_seen"] = min(f1, f2) if (f1 > 0 and f2 > 0) else max(f1, f2)
                            cur["last_seen"] = max(int(cur.get("last_seen", 0) or 0), int(entry.get("last_seen", 0) or 0))
                            srcs = sorted({str(s) for s in (cur.get("sources") or []) + (entry.get("sources") or []) if s})
                            if srcs:
                                cur["sources"] = srcs
                if by_alias:
                    merged_list = sorted(
                        by_alias.values(),
                        key=lambda x: (
                            int(x.get("first_seen", 0) or 0) or 9_999_999_999,
                            int(x.get("last_seen", 0) or 0) or 9_999_999_999,
                            str(x.get("alias") or "").casefold(),
                        ),
                    )
                    if len(merged_list) > 40:
                        merged_list = [merged_list[0]] + sorted(
                            merged_list[1:],
                            key=lambda x: (int(x.get("last_seen", 0) or 0), int(x.get("first_seen", 0) or 0)),
                        )[-39:]
                        merged_list.sort(
                            key=lambda x: (
                                int(x.get("first_seen", 0) or 0) or 9_999_999_999,
                                int(x.get("last_seen", 0) or 0) or 9_999_999_999,
                                str(x.get("alias") or "").casefold(),
                            )
                        )
                    comb["aliases"] = merged_list
                sec_out[ks] = comb
        merged[section] = sec_out

    return merged


def merge_radar_cache_dir(
    cache_dir: Path,
    *,
    state_path: Path = DEFAULT_STATE_PATH,
    community_cache_path: Path = DEFAULT_COMMUNITY_CACHE_PATH,
    alias_history_path: Path = DEFAULT_ALIAS_HISTORY_PATH,
) -> dict[str, bool]:
    """Restaura e mescla monotonicamente `state.json`, `br_community.json` e `alias_history.json` do diretório de Actions Cache."""
    if cache_dir.is_symlink():
        raise ValueError(f"Diretório de cache symlink bloqueado: {cache_dir}")
    if not cache_dir.is_dir():
        return {"state": False, "community": False, "alias_history": False}

    updated = {"state": False, "community": False, "alias_history": False}

    cached_state_file = cache_dir / "state.json"
    if cached_state_file.exists():
        if cached_state_file.is_symlink():
            raise ValueError("Arquivo state.json de cache é symlink bloqueado.")
        cached_st = load_state(cached_state_file)
        if cached_st:
            git_st = load_state(state_path)
            merged_st = merge_radar_state_dicts(git_st, cached_st)
            if merged_st != git_st:
                save_state(state_path, merged_st)
                updated["state"] = True

    cached_comm_file = cache_dir / "br_community.json"
    if cached_comm_file.exists():
        if cached_comm_file.is_symlink():
            raise ValueError("Arquivo br_community.json de cache é symlink bloqueado.")
        cached_comm = load_community_cache(cached_comm_file)
        if cached_comm.get("players") or cached_comm.get("dormant_players"):
            git_comm = load_community_cache(community_cache_path)
            merged_comm = merge_community_cache_dicts(git_comm, cached_comm)
            foreign_reg_path = community_cache_path.parent / SUSPECTED_FOREIGN_BR_PATH.name
            if foreign_reg_path.exists() and not foreign_reg_path.is_symlink():
                foreign_reg = load_suspected_foreign_br_registry(foreign_reg_path)
                cf_pids = get_confirmed_foreign_removed_pids(foreign_reg)
                cf_sids = get_confirmed_foreign_removed_steam_ids(foreign_reg)
                if cf_pids or cf_sids:
                    prune_confirmed_foreign_from_community(merged_comm, cf_pids, cf_sids)
            if merged_comm != git_comm:
                save_community_cache(community_cache_path, merged_comm)
                updated["community"] = True

    cached_ah_file = cache_dir / "alias_history.json"
    if cached_ah_file.exists():
        if cached_ah_file.is_symlink():
            raise ValueError("Arquivo alias_history.json de cache é symlink bloqueado.")
        cached_ah = load_alias_history(cached_ah_file)
        if cached_ah.get("players") or cached_ah.get("legacy_br_players"):
            git_ah = load_alias_history(alias_history_path)
            merged_ah = merge_alias_history_dicts(git_ah, cached_ah)
            if merged_ah != git_ah:
                ah_ts = int(merged_ah.get("updated_at", 0) or 0)
                save_alias_history(alias_history_path, merged_ah, now_ts=ah_ts if ah_ts > 0 else None)
                updated["alias_history"] = True

    return updated


def evaluate_git_checkpoint(
    git_state: dict[str, Any],
    local_state: dict[str, Any],
    *,
    min_interval_sec: int = DEFAULT_GIT_CHECKPOINT_INTERVAL_SEC,
    force: bool = False,
) -> tuple[bool, str]:
    """
    Decide se a sessão deve fazer `git commit/push` em `main` (checkpoint público) ou permanecer apenas
    no GitHub Actions Cache privado (reduzindo pushes e clones de bots externos em >90%).

    Faz checkpoint na `main` quando:
    - `force=True` (execução manual forçada);
    - não há baseline anterior no git;
    - IDs de mensagens do Painel Discord ou `layout_version` mudaram;
    - Veteranos ativos no CoH3 mudaram (mantém 4ª checagem do Scheduler/Tracker sincronizada em tempo real);
    - já passaram `>= min_interval_sec` (padrão 6h) desde o último checkpoint commitado na `main`.
    """
    if force:
        return True, "force_sync"
    if not isinstance(local_state, dict) or not local_state:
        return False, "empty_local_state"
    if not isinstance(git_state, dict) or not git_state:
        return True, "initial_baseline"

    if _extract_panel_message_ids(git_state) != _extract_panel_message_ids(local_state):
        return True, "panel_message_ids_changed"
    if int(git_state.get("layout_version", 0) or 0) != int(local_state.get("layout_version", 0) or 0):
        return True, "panel_layout_version_changed"

    git_coh3_pids = {int(p) for p in (git_state.get("last_alert_coh3_pids") or []) if str(p).isdigit()}
    local_coh3_pids = {int(p) for p in (local_state.get("last_alert_coh3_pids") or []) if str(p).isdigit()}
    if git_coh3_pids != local_coh3_pids:
        return True, "veteranos_coh3_pids_changed"

    git_fast_sids = _extract_fast_sig_coh3_steam_ids(git_state)
    local_fast_sids = _extract_fast_sig_coh3_steam_ids(local_state)
    if git_fast_sids != local_fast_sids:
        return True, "veteranos_fast_sig_changed"

    git_ts = int(git_state.get("last_sync_ts", 0) or 0)
    local_ts = int(local_state.get("last_sync_ts", 0) or 0)
    interval = max(300, int(min_interval_sec))
    elapsed = local_ts - git_ts
    if git_ts <= 0 or elapsed >= interval:
        return True, f"periodic_checkpoint_elapsed_{max(0, elapsed)}s"

    remaining_min = max(1, (interval - max(0, elapsed) + 59) // 60)
    return False, f"actions_cache_only_next_git_checkpoint_in_{remaining_min}m"


def main() -> int:
    parser = argparse.ArgumentParser(description="CoH3 Brasil — Radar de Lobby Ao Vivo (Steam XML + Relic API)")
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE_PATH, help="Caminho para state.json")
    parser.add_argument("--force", action="store_true", help="Força atualização imediata do Painel Vivo no Discord")
    parser.add_argument("--verify-webhook", action="store_true", help="Verifica conectividade do Webhook antes do ciclo")
    parser.add_argument(
        "--merge-cache-dir",
        type=Path,
        default=None,
        help="Mescla monotonicamente state.json/br_community.json/alias_history.json restaurados do Actions Cache e encerra",
    )
    parser.add_argument(
        "--check-git-checkpoint",
        type=Path,
        default=None,
        help="Compara state.json atual com snapshot baseline da main; retorna 0 se deve commitar ou 10 se deve manter só no Actions Cache",
    )
    parser.add_argument(
        "--checkpoint-interval-sec",
        type=int,
        default=DEFAULT_GIT_CHECKPOINT_INTERVAL_SEC,
        help="Intervalo periódico em segundos para checkpoint no git (padrão 21600 = 6h)",
    )
    parser.add_argument(
        "--loop-cycles",
        type=int,
        default=1,
        help="Número de ciclos consecutivos nesta sessão (1 a 24, padrão 1)",
    )
    parser.add_argument(
        "--loop-interval-sec",
        type=int,
        default=300,
        help="Intervalo alvo em segundos entre o início de cada ciclo (60 a 900, padrão 300 = 5 min)",
    )
    args = parser.parse_args()

    if args.merge_cache_dir is not None:
        try:
            res = merge_radar_cache_dir(args.merge_cache_dir, state_path=args.state)
            logger.info("[ACTIONS CACHE MERGE] Resultado: %s", res)
            return 0
        except Exception as exc:
            logger.error("[ACTIONS CACHE MERGE] Falha/bloqueio de segurança: %s", redact_secrets(exc))
            return 1

    if args.check_git_checkpoint is not None:
        if args.check_git_checkpoint.is_symlink():
            logger.error("[GIT CHECKPOINT] Baseline symlink bloqueado: %s", args.check_git_checkpoint)
            return 1
        git_st = load_state(args.check_git_checkpoint) if args.check_git_checkpoint.is_file() else {}
        local_st = load_state(args.state)
        should_push, reason = evaluate_git_checkpoint(
            git_st,
            local_st,
            min_interval_sec=max(300, int(args.checkpoint_interval_sec or DEFAULT_GIT_CHECKPOINT_INTERVAL_SEC)),
            force=bool(args.force),
        )
        print(f"should_push={str(should_push).lower()} reason={reason}", flush=True)
        return 0 if should_push else GIT_CHECKPOINT_SKIP_EXIT_CODE

    cycles = max(1, min(int(args.loop_cycles or 1), MAX_SAFE_LOOP_CYCLES))
    interval_sec = max(MIN_SAFE_LOOP_INTERVAL_SEC, min(int(args.loop_interval_sec or 300), MAX_SAFE_LOOP_INTERVAL_SEC))

    had_error = False
    for idx in range(cycles):
        cycle_start = time.monotonic()
        try:
            run_lobby_radar_sync(
                state_path=args.state,
                force=bool(args.force) if idx == 0 else False,
                verify_webhook=bool(args.verify_webhook) if idx == 0 else False,
            )
        except Exception as exc:
            had_error = True
            logger.exception(
                "Erro no ciclo %d/%d do Radar de Lobby Ao Vivo: %s",
                idx + 1,
                cycles,
                redact_secrets(exc),
            )
            if cycles == 1:
                return 1

        if idx + 1 < cycles:
            elapsed = time.monotonic() - cycle_start
            sleep_sec = max(5.0, float(interval_sec) - elapsed)
            logger.info(
                "[RADAR LOOP] Ciclo %d/%d concluído em %.1fs; próximo ciclo em %.0fs.",
                idx + 1,
                cycles,
                elapsed,
                sleep_sec,
            )
            time.sleep(sleep_sec)

    return 1 if (had_error and cycles == 1) else 0


if __name__ == "__main__":
    sys.exit(main())
