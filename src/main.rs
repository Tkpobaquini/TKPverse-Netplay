use axum::{
    extract::{Query, Request, State},
    http::{header::ORIGIN, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use socketioxide::{
    extract::{AckSender, Data, SocketRef, State as SocketState},
    SocketIo,
};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::RwLock;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tracing::{info, warn};

const DEFAULT_MAX_ROOMS: usize = 50;
const MAX_ROOM_ID_LEN: usize = 128;
const MAX_PLAYER_ID_LEN: usize = 128;
const MAX_ROOM_NAME_LEN: usize = 80;
const MAX_PLAYER_NAME_LEN: usize = 48;
const MAX_GAME_ID_LEN: usize = 64;
const MAX_DOMAIN_LEN: usize = 128;
const MAX_PASSWORD_LEN: usize = 128;
const MAX_PLAYERS_PER_ROOM: usize = 16;
const MAX_PEERS_PER_ROOM: usize = 64;

const MAX_SIGNAL_PAYLOAD_BYTES: usize = 64 * 1024;
const MAX_DATA_MESSAGE_BYTES: usize = 256 * 1024;
const MAX_SNAPSHOT_BYTES: usize = 256 * 1024;
const MAX_INPUT_BYTES: usize = 4 * 1024;
const MAX_CHAT_RAW_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone)]
struct SocketIndex {
    session_id: String,
    player_id: String,
    last_chat_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Peer {
    source: String,
    target: String,
}

#[derive(Debug, Clone)]
struct Room {
    owner: String,
    players: HashMap<String, Value>,
    peers: Vec<Peer>,
    room_name: String,
    game_id: String,
    domain: String,
    password: Option<String>,
    max_players: usize,
}

#[derive(Clone)]
struct AppState {
    rooms: Arc<RwLock<HashMap<String, Room>>>,
    index: Arc<RwLock<HashMap<String, SocketIndex>>>,
    games: Arc<RwLock<HashMap<String, Value>>>,
    max_rooms: usize,
}

#[derive(Clone)]
struct OriginConfig {
    allowed: Arc<HashSet<String>>,
}

#[derive(Deserialize)]
struct ListQuery {
    domain: Option<String>,
    game_id: Option<String>,
}

#[derive(Serialize)]
struct RoomInfo {
    room_name: String,
    current: usize,
    max: usize,
    player_name: String,
    #[serde(rename = "hasPassword")]
    has_password: bool,
    #[serde(rename = "gameId")]
    game_id: String,
}

#[derive(Deserialize)]
struct OpenRoomData {
    extra: Option<Value>,
    password: Option<String>,
    #[serde(rename = "maxPlayers")]
    max_players: Option<usize>,
}

#[derive(Deserialize)]
struct JoinRoomData {
    extra: Option<Value>,
    password: Option<String>,
}

#[derive(Deserialize)]
struct WebRtcSignalData {
    target: Option<String>,
    candidate: Option<Value>,
    offer: Option<Value>,
    answer: Option<Value>,
    #[serde(rename = "requestRenegotiate")]
    request_renegotiate: Option<bool>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_millis() as u64
}

fn normalize_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        Some(lower)
    } else {
        None
    }
}

fn parse_allowed_origins() -> (Vec<HeaderValue>, HashSet<String>) {
    let raw = std::env::var("ALLOWED_ORIGINS").unwrap_or_default();
    let mut header_values = Vec::new();
    let mut normalized_set = HashSet::new();

    for part in raw.split(',') {
        let Some(norm) = normalize_origin(part) else {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                warn!(
                    origin = trimmed,
                    "Ignoring invalid ALLOWED_ORIGINS entry (must start with http:// or https://)"
                );
            }
            continue;
        };

        if normalized_set.insert(norm.clone()) {
            match HeaderValue::from_str(&norm) {
                Ok(hv) => header_values.push(hv),
                Err(_) => {
                    warn!(
                        origin = norm.as_str(),
                        "Ignoring ALLOWED_ORIGINS entry with invalid HTTP header characters"
                    );
                    normalized_set.remove(&norm);
                }
            }
        }
    }

    (header_values, normalized_set)
}

fn parse_max_rooms() -> usize {
    match std::env::var("MAX_ROOMS") {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return DEFAULT_MAX_ROOMS;
            }
            match trimmed.parse::<usize>() {
                Ok(n) if n > 0 => n,
                _ => {
                    warn!(
                        value = trimmed,
                        default = DEFAULT_MAX_ROOMS,
                        "Invalid MAX_ROOMS value; falling back to default"
                    );
                    DEFAULT_MAX_ROOMS
                }
            }
        }
        Err(_) => DEFAULT_MAX_ROOMS,
    }
}

fn sanitize_limited_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(max_chars)
        .collect()
}

fn sanitize_identifier(raw: &str, max_chars: usize) -> String {
    let cleaned = sanitize_limited_text(raw, max_chars);
    if cleaned.chars().any(char::is_whitespace) {
        cleaned.split_whitespace().collect::<Vec<_>>().join("")
    } else {
        cleaned
    }
}

fn normalize_password(p: Option<String>) -> Option<String> {
    let raw = p?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return None;
    }
    let clean: String = trimmed
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_PASSWORD_LEN)
        .collect();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn v_to_string_lossy(v: &Value, k: &str) -> Option<String> {
    let x = v.get(k)?;
    if let Some(s) = x.as_str() {
        Some(s.to_string())
    } else if x.is_number() || x.is_boolean() {
        Some(x.to_string())
    } else {
        None
    }
}

fn value_to_string_lossy(x: &Value) -> Option<String> {
    if let Some(s) = x.as_str() {
        Some(s.to_string())
    } else if x.is_number() || x.is_boolean() {
        Some(x.to_string())
    } else {
        None
    }
}

fn json_byte_len(v: &Value) -> usize {
    serde_json::to_vec(v).map(|bytes| bytes.len()).unwrap_or(usize::MAX)
}

async fn enforce_allowed_origins(
    State(origin_cfg): State<OriginConfig>,
    req: Request,
    next: Next,
) -> Response {
    if origin_cfg.allowed.is_empty() {
        return next.run(req).await;
    }

    let path = req.uri().path();
    let is_socketio = path.starts_with("/socket.io");
    let origin_header = req.headers().get(ORIGIN).and_then(|v| v.to_str().ok());

    if let Some(raw_origin) = origin_header {
        let is_allowed = normalize_origin(raw_origin)
            .map(|norm| origin_cfg.allowed.contains(&norm))
            .unwrap_or(false);

        if !is_allowed {
            warn!(
                path = path,
                origin = raw_origin,
                "Blocked request from unauthorized Origin"
            );
            return (StatusCode::FORBIDDEN, "Origin not allowed").into_response();
        }
    } else if is_socketio {
        warn!(
            path = path,
            "Blocked Socket.IO handshake without Origin header"
        );
        return (StatusCode::FORBIDDEN, "Origin header required").into_response();
    }

    next.run(req).await
}

async fn list_rooms(
    Query(q): Query<ListQuery>,
    State(state): State<AppState>,
) -> Json<HashMap<String, RoomInfo>> {
    let Some(dom) = q.domain else {
        return Json(HashMap::new());
    };
    let Some(gid) = q.game_id else {
        return Json(HashMap::new());
    };

    let clean_dom = sanitize_limited_text(&dom, MAX_DOMAIN_LEN);
    let clean_gid = sanitize_limited_text(&gid, MAX_GAME_ID_LEN);
    if clean_dom.is_empty() || clean_gid.is_empty() {
        return Json(HashMap::new());
    }

    let rooms = state.rooms.read().await;
    let mut out = HashMap::new();

    for (session_id, room) in rooms.iter() {
        if room.domain != clean_dom || room.game_id != clean_gid {
            continue;
        }

        let owner_name = room
            .players
            .values()
            .find(|p| p.get("socketId").and_then(|v| v.as_str()) == Some(room.owner.as_str()))
            .and_then(|p| p.get("player_name").and_then(|v| v.as_str()))
            .unwrap_or("Unknown");

        out.insert(
            session_id.clone(),
            RoomInfo {
                room_name: room.room_name.clone(),
                current: room.players.len(),
                max: room.max_players,
                player_name: owner_name.to_string(),
                has_password: room.password.is_some(),
                game_id: room.game_id.clone(),
            },
        );
    }

    Json(out)
}

async fn games(State(state): State<AppState>) -> Json<HashMap<String, Value>> {
    let g = state.games.read().await;
    Json(g.clone())
}

fn collect_socket_ids(players: &HashMap<String, Value>) -> Vec<String> {
    players
        .values()
        .filter_map(|p| {
            p.get("socketId")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .collect()
}

async fn emit_to_sockets_including_self(
    s: &SocketRef,
    socket_ids: &[String],
    event: &str,
    payload: &Value,
) {
    let me = s.id.to_string();
    for sid in socket_ids {
        if sid == &me {
            let _ = s.emit(event, payload);
        } else {
            let _ = s.to(sid.clone()).emit(event, payload).await;
        }
    }
}

async fn emit_to_sockets_excluding_self(
    s: &SocketRef,
    socket_ids: &[String],
    event: &str,
    payload: &Value,
) {
    let me = s.id.to_string();
    for sid in socket_ids {
        if sid != &me {
            let _ = s.to(sid.clone()).emit(event, payload).await;
        }
    }
}

async fn leave_internal(s: &SocketRef, state: &AppState) {
    let sid = s.id.to_string();

    let idx = {
        let mut index = state.index.write().await;
        index.remove(&sid)
    };
    let Some(idx) = idx else { return };

    let session_id = idx.session_id;
    let player_id = idx.player_id;

    let mut players_snapshot: HashMap<String, Value> = HashMap::new();
    let mut socket_ids_snapshot: Vec<String> = vec![];
    let mut new_owner_renegotiate: Option<(String, String)> = None;

    {
        let mut rooms = state.rooms.write().await;
        if let Some(room) = rooms.get_mut(&session_id) {
            room.players.remove(&player_id);
            room.peers.retain(|p| p.source != sid && p.target != sid);

            if room.owner == sid && !room.players.is_empty() {
                if let Some(next_owner) = room
                    .players
                    .values()
                    .next()
                    .and_then(|v| v.get("socketId"))
                    .and_then(|v| v.as_str())
                {
                    let new_owner = next_owner.to_string();
                    room.owner = new_owner.clone();

                    for peer in room.peers.iter_mut() {
                        if peer.source == sid {
                            peer.source = new_owner.clone();
                        }
                    }

                    if let Some(first_peer) = room.peers.first() {
                        new_owner_renegotiate = Some((new_owner, first_peer.target.clone()));
                    }
                }
            }

            players_snapshot = room.players.clone();
            socket_ids_snapshot = collect_socket_ids(&players_snapshot);

            if room.players.is_empty() {
                rooms.remove(&session_id);
            }
        }
    }

    if let Some((new_owner_socket_id, target_socket_id)) = new_owner_renegotiate {
        let payload = json!({ "target": target_socket_id, "requestRenegotiate": true });
        let _ = s.to(new_owner_socket_id).emit("webrtc-signal", &payload).await;
    }

    if !socket_ids_snapshot.is_empty() {
        let payload = Value::Object(players_snapshot.into_iter().collect());
        emit_to_sockets_excluding_self(s, &socket_ids_snapshot, "users-updated", &payload).await;
    }

    let _ = s.leave(session_id);
}

fn build_sanitized_player_extra(
    raw_extra: &Value,
    session_id: &str,
    player_id: &str,
    room_name: &str,
    game_id: &str,
    domain: &str,
    socket_id: &str,
) -> Value {
    let player_name = v_to_string_lossy(raw_extra, "player_name")
        .or_else(|| v_to_string_lossy(raw_extra, "playerName"))
        .map(|s| sanitize_limited_text(&s, MAX_PLAYER_NAME_LEN))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Player".to_string());

    json!({
        "domain": domain,
        "game_id": game_id,
        "room_name": room_name,
        "player_name": player_name,
        "userid": player_id,
        "sessionid": session_id,
        "socketId": socket_id,
    })
}

async fn on_connect(socket: SocketRef) {
    socket.join(socket.id.to_string());

    socket.on(
        "open-room",
        |s: SocketRef,
         Data::<OpenRoomData>(data),
         SocketState::<AppState>(state),
         ack: AckSender| async move {
            let extra = data.extra.unwrap_or_else(|| json!({}));
            if !extra.is_object() {
                let _ = ack.send(&("Invalid extra payload",));
                return;
            }

            let raw_session_id = v_to_string_lossy(&extra, "sessionid").unwrap_or_default();
            let raw_player_id = v_to_string_lossy(&extra, "userid")
                .or_else(|| v_to_string_lossy(&extra, "playerId"))
                .unwrap_or_default();

            let session_id = sanitize_identifier(&raw_session_id, MAX_ROOM_ID_LEN);
            let player_id = sanitize_identifier(&raw_player_id, MAX_PLAYER_ID_LEN);

            if session_id.is_empty() || player_id.is_empty() {
                let _ = ack.send(&("Invalid data: sessionId and playerId required",));
                return;
            }

            // Evita salas huérfanas si el mismo socket cambia de sala sin leave-room previo
            leave_internal(&s, &state).await;

            let room_name = v_to_string_lossy(&extra, "room_name")
                .map(|n| sanitize_limited_text(&n, MAX_ROOM_NAME_LEN))
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| format!("Room {}", session_id));

            let game_id = v_to_string_lossy(&extra, "game_id")
                .map(|g| sanitize_identifier(&g, MAX_GAME_ID_LEN))
                .filter(|g| !g.is_empty())
                .unwrap_or_else(|| "default".into());

            let domain = v_to_string_lossy(&extra, "domain")
                .map(|d| sanitize_identifier(&d, MAX_DOMAIN_LEN))
                .filter(|d| !d.is_empty())
                .unwrap_or_else(|| "unknown".into());

            let max_players = data.max_players.unwrap_or(4).clamp(1, MAX_PLAYERS_PER_ROOM);
            let password = normalize_password(data.password);

            let sanitized_extra = build_sanitized_player_extra(
                &extra,
                &session_id,
                &player_id,
                &room_name,
                &game_id,
                &domain,
                &s.id.to_string(),
            );

            let mut players = HashMap::new();
            players.insert(player_id.clone(), sanitized_extra);

            {
                let mut rooms = state.rooms.write().await;
                rooms.retain(|_, r| !r.players.is_empty());

                if rooms.contains_key(&session_id) {
                    let _ = ack.send(&("Room already exists",));
                    return;
                }

                if rooms.len() >= state.max_rooms {
                    warn!(
                        active_rooms = rooms.len(),
                        max_rooms = state.max_rooms,
                        "Rejected open-room because MAX_ROOMS limit was reached"
                    );
                    let _ = ack.send(&("Server room limit reached",));
                    return;
                }

                rooms.insert(
                    session_id.clone(),
                    Room {
                        owner: s.id.to_string(),
                        players: players.clone(),
                        peers: vec![],
                        room_name,
                        game_id,
                        domain,
                        password,
                        max_players,
                    },
                );
            }

            s.join(session_id.clone());

            {
                let mut index = state.index.write().await;
                index.insert(
                    s.id.to_string(),
                    SocketIndex {
                        session_id: session_id.clone(),
                        player_id: player_id.clone(),
                        last_chat_at: 0,
                    },
                );
            }

            let _ = ack.send(&(Value::Null,));

            let socket_ids = vec![s.id.to_string()];
            let payload = json!(players);
            emit_to_sockets_including_self(&s, &socket_ids, "users-updated", &payload).await;
        },
    );

    socket.on(
        "join-room",
        |s: SocketRef,
         Data::<JoinRoomData>(data),
         SocketState::<AppState>(state),
         ack: AckSender| async move {
            let extra = data.extra.unwrap_or_else(|| json!({}));
            if !extra.is_object() {
                let _ = ack.send(&("Invalid extra payload",));
                return;
            }

            let raw_session_id = v_to_string_lossy(&extra, "sessionid").unwrap_or_default();
            let raw_player_id = v_to_string_lossy(&extra, "userid")
                .or_else(|| v_to_string_lossy(&extra, "playerId"))
                .unwrap_or_default();

            let session_id = sanitize_identifier(&raw_session_id, MAX_ROOM_ID_LEN);
            let player_id = sanitize_identifier(&raw_player_id, MAX_PLAYER_ID_LEN);

            if session_id.is_empty() || player_id.is_empty() {
                let _ = ack.send(&("Invalid data: sessionId and playerId required",));
                return;
            }

            leave_internal(&s, &state).await;

            let provided_pw = normalize_password(data.password);

            let (players_snapshot, socket_ids_snapshot) = {
                let mut rooms = state.rooms.write().await;
                let Some(room) = rooms.get_mut(&session_id) else {
                    let _ = ack.send(&("Room not found",));
                    return;
                };

                if let Some(ref room_pw) = room.password {
                    if provided_pw.as_deref() != Some(room_pw.as_str()) {
                        let _ = ack.send(&("Incorrect password",));
                        return;
                    }
                }

                if !room.players.contains_key(&player_id) && room.players.len() >= room.max_players
                {
                    let _ = ack.send(&("Room full",));
                    return;
                }

                let domain = v_to_string_lossy(&extra, "domain")
                    .map(|d| sanitize_identifier(&d, MAX_DOMAIN_LEN))
                    .filter(|d| !d.is_empty())
                    .unwrap_or_else(|| room.domain.clone());

                let sanitized_extra = build_sanitized_player_extra(
                    &extra,
                    &session_id,
                    &player_id,
                    &room.room_name,
                    &room.game_id,
                    &domain,
                    &s.id.to_string(),
                );

                room.players.insert(player_id.clone(), sanitized_extra);

                let snap = room.players.clone();
                let sids = collect_socket_ids(&snap);
                (snap, sids)
            };

            s.join(session_id.clone());

            {
                let mut index = state.index.write().await;
                index.insert(
                    s.id.to_string(),
                    SocketIndex {
                        session_id: session_id.clone(),
                        player_id: player_id.clone(),
                        last_chat_at: 0,
                    },
                );
            }

            let _ = ack.send(&(Value::Null, json!(players_snapshot.clone())));

            let payload = json!(players_snapshot);
            emit_to_sockets_including_self(&s, &socket_ids_snapshot, "users-updated", &payload)
                .await;
        },
    );

    socket.on(
        "leave-room",
        |s: SocketRef, SocketState::<AppState>(state)| async move {
            leave_internal(&s, &state).await;
        },
    );

    socket.on_disconnect(|s: SocketRef, SocketState::<AppState>(state)| async move {
        leave_internal(&s, &state).await;
    });

    socket.on(
        "chat-message",
        |s: SocketRef, Data::<Value>(data), SocketState::<AppState>(state), ack: AckSender| async move {
            if json_byte_len(&data) > MAX_CHAT_RAW_BYTES {
                let _ = ack.send(&(json!({ "ok": false, "error": "Payload too large" }),));
                return;
            }

            let (session_id, player_id, now) = {
                let mut index_lock = state.index.write().await;
                let Some(idx) = index_lock.get_mut(&s.id.to_string()) else {
                    let _ = ack.send(&(json!({ "ok": false, "error": "Not in a room" }),));
                    return;
                };

                let now = now_ms();
                if now.saturating_sub(idx.last_chat_at) < 400 {
                    let _ = ack.send(&(json!({ "ok": false, "error": "Slow down" }),));
                    return;
                }

                idx.last_chat_at = now;
                (idx.session_id.clone(), idx.player_id.clone(), now)
            };

            let mut to_str = "all".to_string();
            let mut message = String::new();

            if let Some(msg_str) = data.as_str() {
                message = msg_str.to_string();
            } else if let Some(obj) = data.as_object() {
                if let Some(t) = obj.get("to").and_then(value_to_string_lossy) {
                    to_str = t;
                }
                if let Some(m) = obj.get("message").and_then(|v| v.as_str()) {
                    message = m.to_string();
                }
            }

            message = sanitize_limited_text(
                &message.split_whitespace().collect::<Vec<_>>().join(" "),
                300,
            );

            if message.is_empty() {
                let _ = ack.send(&(json!({ "ok": false, "error": "Empty message" }),));
                return;
            }

            to_str = sanitize_identifier(&to_str, MAX_PLAYER_ID_LEN);
            if to_str.is_empty() {
                to_str = "all".to_string();
            }

            let (player_name, socket_ids, target_socket_opt) = {
                let rooms = state.rooms.read().await;
                let Some(room) = rooms.get(&session_id) else {
                    let _ = ack.send(&(json!({ "ok": false, "error": "Room not found" }),));
                    return;
                };

                let Some(from_player) = room.players.get(&player_id) else {
                    let _ = ack.send(&(json!({ "ok": false, "error": "Not in room" }),));
                    return;
                };

                let player_name = v_to_string_lossy(from_player, "player_name")
                    .map(|n| sanitize_limited_text(&n, MAX_PLAYER_NAME_LEN))
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| "Unknown".to_string());

                let socket_ids = collect_socket_ids(&room.players);

                let is_private = !to_str.eq_ignore_ascii_case("all") && to_str != player_id;

                let target_socket_opt = if is_private {
                    if let Some(target_player) = room.players.get(&to_str) {
                        target_player
                            .get("socketId")
                            .and_then(|v| v.as_str())
                            .map(|x| x.to_string())
                    } else {
                        let is_socket = room.players.values().any(|p| {
                            p.get("socketId").and_then(|v| v.as_str()) == Some(to_str.as_str())
                        });
                        if is_socket {
                            Some(to_str.clone())
                        } else {
                            None
                        }
                    }
                } else {
                    None
                };

                (player_name, socket_ids, target_socket_opt)
            };

            let payload = json!({
                "ts": now,
                "to": if target_socket_opt.is_some() { to_str.clone() } else { "all".to_string() },
                "userid": player_id,
                "player_name": player_name,
                "message": message
            });

            if let Some(target_socket) = target_socket_opt {
                let _ = s.emit("chat-message", &payload);
                let _ = s.to(target_socket).emit("chat-message", &payload).await;
            } else {
                emit_to_sockets_including_self(&s, &socket_ids, "chat-message", &payload).await;
            }

            let _ = ack.send(&(json!({ "ok": true }),));
        },
    );

    socket.on(
        "webrtc-signal",
        |s: SocketRef, SocketState::<AppState>(state), Data::<WebRtcSignalData>(data)| async move {
            let sender = s.id.to_string();

            let session_id_opt = {
                let idx = state.index.read().await;
                idx.get(&sender).map(|x| x.session_id.clone())
            };
            let Some(session_id) = session_id_opt else {
                return;
            };

            let request = data.request_renegotiate.unwrap_or(false);
            let target = sanitize_identifier(
                data.target.as_deref().unwrap_or_default(),
                MAX_PLAYER_ID_LEN,
            );

            if target.is_empty() || target == sender {
                return;
            }

            let mut m = serde_json::Map::<String, Value>::new();
            m.insert("sender".into(), json!(sender.clone()));

            if request {
                m.insert("requestRenegotiate".into(), json!(true));
            } else {
                if let Some(c) = data.candidate {
                    m.insert("candidate".into(), c);
                }
                if let Some(o) = data.offer {
                    m.insert("offer".into(), o);
                }
                if let Some(a) = data.answer {
                    m.insert("answer".into(), a);
                }
            }

            let payload = Value::Object(m);
            if json_byte_len(&payload) > MAX_SIGNAL_PAYLOAD_BYTES {
                warn!(
                    sender = sender.as_str(),
                    "Dropped oversized webrtc-signal payload"
                );
                return;
            }

            let target_in_same_room = {
                let mut rooms = state.rooms.write().await;
                let Some(room) = rooms.get_mut(&session_id) else {
                    return;
                };

                let is_target_member = room.players.values().any(|p| {
                    p.get("socketId").and_then(|v| v.as_str()) == Some(target.as_str())
                });

                if !is_target_member {
                    return;
                }

                if payload.get("offer").is_some() && room.peers.len() < MAX_PEERS_PER_ROOM {
                    let exists = room
                        .peers
                        .iter()
                        .any(|p| p.source == sender && p.target == target);
                    if !exists {
                        room.peers.push(Peer {
                            source: sender.clone(),
                            target: target.clone(),
                        });
                    }
                }

                true
            };

            if target_in_same_room {
                let _ = s.to(target).emit("webrtc-signal", &payload).await;
            }
        },
    );

    socket.on(
        "data-message",
        |s: SocketRef, SocketState::<AppState>(state), Data::<Value>(d)| async move {
            if json_byte_len(&d) > MAX_DATA_MESSAGE_BYTES {
                return;
            }

            let session_id = {
                let idx = state.index.read().await;
                idx.get(&s.id.to_string()).map(|x| x.session_id.clone())
            };
            let Some(session_id) = session_id else { return };

            let socket_ids = {
                let rooms = state.rooms.read().await;
                rooms
                    .get(&session_id)
                    .map(|r| collect_socket_ids(&r.players))
                    .unwrap_or_default()
            };

            emit_to_sockets_excluding_self(&s, &socket_ids, "data-message", &d).await;
        },
    );

    socket.on(
        "snapshot",
        |s: SocketRef, SocketState::<AppState>(state), Data::<Value>(d)| async move {
            if json_byte_len(&d) > MAX_SNAPSHOT_BYTES {
                return;
            }

            let session_id = {
                let idx = state.index.read().await;
                idx.get(&s.id.to_string()).map(|x| x.session_id.clone())
            };
            let Some(session_id) = session_id else { return };

            let socket_ids = {
                let rooms = state.rooms.read().await;
                rooms
                    .get(&session_id)
                    .map(|r| collect_socket_ids(&r.players))
                    .unwrap_or_default()
            };

            emit_to_sockets_excluding_self(&s, &socket_ids, "snapshot", &d).await;
        },
    );

    socket.on(
        "input",
        |s: SocketRef, SocketState::<AppState>(state), Data::<Value>(d)| async move {
            if json_byte_len(&d) > MAX_INPUT_BYTES {
                return;
            }

            let session_id = {
                let idx = state.index.read().await;
                idx.get(&s.id.to_string()).map(|x| x.session_id.clone())
            };
            let Some(session_id) = session_id else { return };

            let socket_ids = {
                let rooms = state.rooms.read().await;
                rooms
                    .get(&session_id)
                    .map(|r| collect_socket_ids(&r.players))
                    .unwrap_or_default()
            };

            emit_to_sockets_excluding_self(&s, &socket_ids, "input", &d).await;
        },
    );
}

#[tokio::main]
async fn main() {
    let _ = tracing_subscriber::fmt::try_init();

    let (allowed_origin_headers, allowed_origin_set) = parse_allowed_origins();
    let max_rooms = parse_max_rooms();

    if allowed_origin_set.is_empty() {
        warn!(
            "ALLOWED_ORIGINS is unset or empty; CORS and Socket.IO Origin restriction are disabled. Set ALLOWED_ORIGINS (e.g. https://tkpverse.netlify.app,http://localhost:3000) in production."
        );
    } else {
        info!(
            origins = ?allowed_origin_set,
            max_rooms = max_rooms,
            "CORS and Socket.IO Origin restrictions enabled"
        );
    }

    let state = AppState {
        rooms: Arc::new(RwLock::new(HashMap::new())),
        index: Arc::new(RwLock::new(HashMap::new())),
        games: Arc::new(RwLock::new(HashMap::new())),
        max_rooms,
    };

    let cleanup = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            let active_room_ids: HashSet<String> = {
                let mut rooms = cleanup.rooms.write().await;
                rooms.retain(|_, r| !r.players.is_empty());
                rooms.keys().cloned().collect()
            };

            let mut index = cleanup.index.write().await;
            index.retain(|_, entry| active_room_ids.contains(&entry.session_id));
        }
    });

    let (layer, io) = SocketIo::builder()
        .max_payload(512 * 1024)
        .with_state(state.clone())
        .build_layer();
    io.ns("/", on_connect);

    let cors = if allowed_origin_headers.is_empty() {
        CorsLayer::new()
            .allow_methods(Any)
            .allow_headers(Any)
            .allow_origin(Any)
    } else {
        let allowed_for_predicate = allowed_origin_set.clone();
        CorsLayer::new()
            .allow_methods(Any)
            .allow_headers(Any)
            .allow_origin(AllowOrigin::predicate(move |origin, _| {
                origin
                    .to_str()
                    .ok()
                    .and_then(normalize_origin)
                    .map(|norm| allowed_for_predicate.contains(&norm))
                    .unwrap_or(false)
            }))
    };

    let origin_guard = OriginConfig {
        allowed: Arc::new(allowed_origin_set),
    };

    let app = Router::new()
        .route("/list", get(list_rooms))
        .route("/games", get(games))
        .with_state(state)
        .layer(layer)
        .layer(middleware::from_fn_with_state(
            origin_guard,
            enforce_allowed_origins,
        ))
        .layer(cors);

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .unwrap_or(3000);

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    info!(%addr, max_rooms, "Starting TKPverse Netplay Rust signaling server");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("Failed to bind TCP listener");
    axum::serve(listener, app)
        .await
        .expect("HTTP server exited with error");
}
