//! A USP Service with one object of parameters and events: no tables
//! and no commands.
//!
//! As obuspa runs it: the Service sends its UDS handshake first (the
//! Broker answers only after), then Register. The Broker follows with
//! GetSupportedDM for the registered path, a Get of
//! `Device.LocalAgent.Subscription.` to sync subscriptions, and an Add
//! there for each Controller subscription that reaches this object.
//! Events are sent only against those subscriptions, with the
//! subscription's ID. A disconnect deregisters everything, so each
//! connection registers afresh and starts with no subscriptions.

use crate::pb::{self, Value};
use crate::{message, record, uds};
use std::io;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// Where a Broker's socket for Services is found: the path TR-369
/// recommends on the host, and where app runtimes mount it.
const BROKER_SOCKETS: [&str; 2] = [
    "/var/run/usp/broker_controller_path",
    "/run/usp/broker_controller_path",
];
const SUBS: &str = "Device.LocalAgent.Subscription.";

// USP message types (usp-msg-1-5.proto, Header.MsgType).
const ERROR: u64 = 0;
const GET: u64 = 1;
const GET_RESP: u64 = 2;
const NOTIFY: u64 = 3;
const SET: u64 = 4;
const SET_RESP: u64 = 5;
const ADD: u64 = 8;
const ADD_RESP: u64 = 9;
const DELETE: u64 = 10;
const DELETE_RESP: u64 = 11;
const GET_SUPPORTED_DM: u64 = 12;
const GET_SUPPORTED_DM_RESP: u64 = 13;
const GET_INSTANCES: u64 = 14;
const GET_INSTANCES_RESP: u64 = 15;
const REGISTER: u64 = 19;
const REGISTER_RESP: u64 = 20;

// USP error codes.
const ERR_NOT_SUPPORTED: u32 = 7001;
const ERR_INVALID_VALUE: u32 = 7012;
const ERR_NOT_CREATABLE: u32 = 7018;
const ERR_INVALID_PATH: u32 = 7026;

pub struct Param {
    pub name: &'static str,
    /// USP ParamValueType.
    pub ty: u8,
    pub writable: bool,
}

/// What the Service registers: one object, its parameters and events.
pub struct Schema {
    /// UDS endpoint IDs carry exactly two colons (obuspa refuses others).
    pub endpoint: &'static str,
    /// The object's path, with its trailing dot.
    pub root: &'static str,
    pub data_model_uri: &'static str,
    pub params: &'static [Param],
    /// Event names, each with its trailing `!`, and their arguments.
    pub events: &'static [(&'static str, &'static [&'static str])],
}

/// The app's side: current values, and what a Set does.
pub trait Model: Send + 'static {
    /// Parameter names and values. A parameter with nothing to report is
    /// left out.
    fn values(&self) -> Vec<(&'static str, String)>;
    /// Applies every setting or none. The error names the parameter.
    fn set(&mut self, settings: &[(String, String)]) -> Result<(), (String, String)>;
}

/// A Controller's subscription, as the Broker added it to this Service's
/// `Device.LocalAgent.Subscription.{i}.`.
struct Sub {
    instance: usize,
    params: Vec<(String, String)>,
}

impl Sub {
    fn get(&self, k: &str) -> &str {
        self.params
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    }

    fn wants(&self, notif_type: &str, path: &str) -> bool {
        self.get("NotifType") == notif_type
            && self.get("Enable") != "false"
            && self.get("Enable") != "0"
            && self
                .get("ReferenceList")
                .split(',')
                .any(|r| matches(r.trim(), path))
    }
}

/// An Add of one object: the subscription's instance and ID, or refused.
type Added = Result<(usize, String), ()>;

struct Link {
    stream: UnixStream,
    broker: String,
}

pub struct Service<M: Model> {
    schema: &'static Schema,
    model: Arc<Mutex<M>>,
    link: Mutex<Option<Link>>,
    subs: Mutex<Vec<Sub>>,
    next_id: AtomicU64,
}

/// Starts the Service on its own thread. It connects when the Broker's
/// socket exists and reconnects when the Broker restarts.
pub fn start<M: Model>(
    schema: &'static Schema,
    model: Arc<Mutex<M>>,
    socket: Option<String>,
) -> Arc<Service<M>> {
    let s = Arc::new(Service {
        schema,
        model,
        link: Mutex::new(None),
        subs: Mutex::new(Vec::new()),
        next_id: AtomicU64::new(1),
    });
    let t = s.clone();
    thread::Builder::new()
        .name("usp".into())
        .stack_size(256 * 1024)
        .spawn(move || t.run(socket.as_deref()))
        .expect("usp thread");
    s
}

/// Whether `path` is taken by a requested path, where a trailing `.`
/// takes the whole subtree and `*` any one instance number.
fn matches(requested: &str, path: &str) -> bool {
    let (req, whole) = match requested.strip_suffix('.') {
        Some(r) => (r, true),
        None => (requested, false),
    };
    let mut want = req.split('.');
    let mut have = path.trim_end_matches('.').split('.');
    loop {
        match (want.next(), have.next()) {
            (None, None) => return true,
            (None, Some(_)) => return whole,
            (Some(_), None) => return false,
            (Some(w), Some(h)) => {
                let any = w == "*" && h.bytes().all(|b| b.is_ascii_digit());
                if w != h && !any {
                    return false;
                }
            }
        }
    }
}

fn error_msg(id: &str, code: u32, msg: &str, param: Option<&str>) -> Vec<u8> {
    message(id, ERROR, |b| {
        b.msg(3, |e| {
            e.fixed32(1, code).str(2, msg);
            if let Some(p) = param {
                e.msg(3, |pe| {
                    pe.str(1, p).fixed32(2, code).str(3, msg);
                });
            }
        });
    })
}

fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "malformed USP message")
}

/// The name and value of each ParamSetting or CreateParamSetting.
fn settings(of: &[(u32, Value<'_>)]) -> Vec<(String, String)> {
    pb::all(of, 2)
        .map(|s| {
            let s = pb::fields(s.bytes()).unwrap_or_default();
            (
                pb::get(&s, 1).map(Value::str).unwrap_or("").to_string(),
                pb::get(&s, 2).map(Value::str).unwrap_or("").to_string(),
            )
        })
        .collect()
}

impl<M: Model> Service<M> {
    fn run(&self, fixed: Option<&str>) {
        let name = self.schema.endpoint;
        let mut said = false;
        loop {
            let socket = fixed.unwrap_or_else(|| {
                BROKER_SOCKETS
                    .into_iter()
                    .find(|p| std::path::Path::new(p).exists())
                    .unwrap_or(BROKER_SOCKETS[0])
            });
            match self.session(socket) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound && said => {}
                Err(e) => {
                    eprintln!("{name}: {socket}: {e}");
                    said = e.kind() == io::ErrorKind::NotFound;
                }
            }
            *self.link.lock().unwrap() = None;
            self.subs.lock().unwrap().clear();
            thread::sleep(Duration::from_secs(10));
        }
    }

    fn id(&self) -> String {
        format!("svc-{}", self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    fn send(&self, msg: &[u8]) -> io::Result<()> {
        let mut l = self.link.lock().unwrap();
        let l = l
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "no broker"))?;
        let rec = record(self.schema.endpoint, &l.broker, msg);
        uds::send(&mut l.stream, &[(uds::RECORD, &rec)])
    }

    fn session(&self, socket: &str) -> io::Result<()> {
        let mut s = UnixStream::connect(socket)?;
        uds::send(&mut s, &[(uds::HANDSHAKE, self.schema.endpoint.as_bytes())])?;
        let broker = loop {
            let frame = uds::recv(&mut s)?;
            if let Some((_, v)) = frame.iter().find(|(t, _)| *t == uds::HANDSHAKE) {
                break String::from_utf8_lossy(v).into_owned();
            }
            if let Some((_, v)) = frame.iter().find(|(t, _)| *t == uds::ERROR) {
                return Err(io::Error::other(String::from_utf8_lossy(v).into_owned()));
            }
        };
        *self.link.lock().unwrap() = Some(Link {
            stream: s.try_clone()?,
            broker: broker.clone(),
        });
        let root = self.schema.root;
        let reg = message(&self.id(), REGISTER, |b| {
            b.msg(1, |r| {
                r.msg(10, |reg| {
                    reg.msg(2, |p| {
                        p.str(1, root);
                    });
                });
            });
        });
        self.send(&reg)?;
        eprintln!(
            "{}: connected to {broker}, registering {root}",
            self.schema.endpoint
        );
        loop {
            for (t, v) in uds::recv(&mut s)? {
                match t {
                    uds::RECORD => self.on_record(&v)?,
                    uds::ERROR => {
                        return Err(io::Error::other(String::from_utf8_lossy(&v).into_owned()))
                    }
                    _ => {}
                }
            }
        }
    }

    fn on_record(&self, rec: &[u8]) -> io::Result<()> {
        let r = pb::fields(rec).map_err(|_| bad())?;
        let Some(nsc) = pb::get(&r, 7) else {
            // Connect and session records carry nothing this Service needs.
            return Ok(());
        };
        let nsc = pb::fields(nsc.bytes()).map_err(|_| bad())?;
        let payload = pb::get(&nsc, 2).map(Value::bytes).unwrap_or(&[]);
        let msg = pb::fields(payload).map_err(|_| bad())?;
        let header =
            pb::fields(pb::get(&msg, 1).map(Value::bytes).unwrap_or(&[])).map_err(|_| bad())?;
        let id = pb::get(&header, 1)
            .map(Value::str)
            .unwrap_or("")
            .to_string();
        let ty = pb::get(&header, 2).map(Value::uint).unwrap_or(0);
        let body =
            pb::fields(pb::get(&msg, 2).map(Value::bytes).unwrap_or(&[])).map_err(|_| bad())?;
        if ty == REGISTER_RESP || ty == ERROR {
            self.on_answer(ty, &body);
            return Ok(());
        }
        let Some(req) = pb::get(&body, 1) else {
            return Ok(()); // a response to a Notify; nothing else is expected
        };
        let req = pb::fields(req.bytes()).map_err(|_| bad())?;
        let reply = match ty {
            GET => pb::get(&req, 1).map(|g| self.get(&id, g.bytes())),
            GET_SUPPORTED_DM => pb::get(&req, 2).map(|g| self.supported(&id, g.bytes())),
            GET_INSTANCES => pb::get(&req, 3).map(|g| self.instances(&id, g.bytes())),
            SET => pb::get(&req, 4).map(|g| self.set(&id, g.bytes())),
            ADD => pb::get(&req, 5).map(|g| self.add(&id, g.bytes())),
            DELETE => pb::get(&req, 6).map(|g| self.delete(&id, g.bytes())),
            _ => None,
        }
        .unwrap_or_else(|| error_msg(&id, ERR_NOT_SUPPORTED, "message not supported", None));
        self.send(&reply)
    }

    fn on_answer(&self, ty: u64, body: &[(u32, Value<'_>)]) {
        let (name, root) = (self.schema.endpoint, self.schema.root);
        if ty == ERROR {
            let e = pb::get(body, 3)
                .and_then(|e| pb::fields(e.bytes()).ok())
                .unwrap_or_default();
            eprintln!(
                "{name}: broker error {}: {}",
                pb::get(&e, 1).map(Value::uint).unwrap_or(0),
                pb::get(&e, 2).map(Value::str).unwrap_or("")
            );
        } else if registered(body).unwrap_or(false) {
            eprintln!("{name}: registered {root}");
        } else {
            eprintln!("{name}: registration of {root} refused");
        }
    }

    /// Full paths and values of everything a Get can return: the app's
    /// object, and the subscriptions the Broker placed.
    fn all_values(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = self
            .model
            .lock()
            .unwrap()
            .values()
            .into_iter()
            .map(|(k, v)| (format!("{}{k}", self.schema.root), v))
            .collect();
        for s in self.subs.lock().unwrap().iter() {
            for (k, v) in &s.params {
                out.push((format!("{SUBS}{}.{k}", s.instance), v.clone()));
            }
        }
        out
    }

    /// Whether a requested path names this Service's object, a parameter
    /// of it, or the subscription table.
    fn known(&self, requested: &str) -> bool {
        let root = self.schema.root;
        requested.starts_with(SUBS)
            || (requested.ends_with('.') && root.starts_with(requested))
            || self
                .schema
                .params
                .iter()
                .any(|p| requested == format!("{root}{}", p.name))
    }

    fn get(&self, id: &str, g: &[u8]) -> Vec<u8> {
        let f = pb::fields(g).unwrap_or_default();
        let paths: Vec<String> = pb::all(&f, 1).map(|v| v.str().to_string()).collect();
        let values = self.all_values();
        message(id, GET_RESP, |b| {
            b.msg(2, |r| {
                r.msg(1, |gr| {
                    for p in &paths {
                        gr.msg(1, |rpr| {
                            rpr.str(1, p);
                            if !self.known(p) {
                                rpr.fixed32(2, ERR_INVALID_PATH).str(3, "invalid path");
                                return;
                            }
                            let found: Vec<(&str, &str, &str)> = values
                                .iter()
                                .filter(|(k, _)| matches(p, k))
                                .map(|(k, v)| {
                                    let (o, n) = k.rsplit_once('.').unwrap();
                                    (o, n, v.as_str())
                                })
                                .collect();
                            let mut i = 0;
                            while i < found.len() {
                                let obj = found[i].0;
                                let n = found[i..].iter().take_while(|x| x.0 == obj).count();
                                rpr.msg(4, |res| {
                                    res.str(1, &format!("{obj}."));
                                    for (_, k, v) in &found[i..i + n] {
                                        res.entry(2, k, v);
                                    }
                                });
                                i += n;
                            }
                        });
                    }
                });
            });
        })
    }

    fn supported(&self, id: &str, g: &[u8]) -> Vec<u8> {
        let f = pb::fields(g).unwrap_or_default();
        let paths: Vec<String> = pb::all(&f, 1).map(|v| v.str().to_string()).collect();
        let schema = self.schema;
        message(id, GET_SUPPORTED_DM_RESP, |b| {
            b.msg(2, |r| {
                r.msg(2, |resp| {
                    for p in &paths {
                        resp.msg(1, |ror| {
                            ror.str(1, p);
                            if !schema.root.starts_with(p.as_str()) {
                                ror.fixed32(2, ERR_INVALID_PATH).str(3, "invalid path");
                                return;
                            }
                            ror.str(4, schema.data_model_uri);
                            ror.msg(5, |so| {
                                // Read-only, single-instance object.
                                so.str(1, schema.root).uint(2, 0).bool(3, false);
                                for (name, args) in schema.events {
                                    so.msg(5, |se| {
                                        se.str(1, name);
                                        for a in *args {
                                            se.str_item(2, a);
                                        }
                                    });
                                }
                                for p in schema.params {
                                    so.msg(6, |sp| {
                                        // The last field: value changes are
                                        // not notified by this Service.
                                        sp.str(1, p.name)
                                            .uint(2, u64::from(p.writable))
                                            .uint(3, u64::from(p.ty))
                                            .uint(4, 2);
                                    });
                                }
                            });
                        });
                    }
                });
            });
        })
    }

    /// The object has no tables, so the only instances are subscriptions.
    fn instances(&self, id: &str, g: &[u8]) -> Vec<u8> {
        let f = pb::fields(g).unwrap_or_default();
        let paths: Vec<String> = pb::all(&f, 1).map(|v| v.str().to_string()).collect();
        let subs = self.subs.lock().unwrap();
        message(id, GET_INSTANCES_RESP, |b| {
            b.msg(2, |r| {
                r.msg(3, |resp| {
                    for p in &paths {
                        resp.msg(1, |rpr| {
                            rpr.str(1, p);
                            if !self.known(p) {
                                rpr.fixed32(2, ERR_INVALID_PATH).str(3, "invalid path");
                                return;
                            }
                            for s in subs
                                .iter()
                                .filter(|s| matches(p, &format!("{SUBS}{}.", s.instance)))
                            {
                                rpr.msg(4, |ci| {
                                    ci.str(1, &format!("{SUBS}{}.", s.instance)).entry(
                                        2,
                                        "ID",
                                        s.get("ID"),
                                    );
                                });
                            }
                        });
                    }
                });
            });
        })
    }

    fn set(&self, id: &str, g: &[u8]) -> Vec<u8> {
        let f = pb::fields(g).unwrap_or_default();
        let root = self.schema.root;
        let mut all = Vec::new();
        for uo in pb::all(&f, 2) {
            let uo = pb::fields(uo.bytes()).unwrap_or_default();
            let obj = pb::get(&uo, 1).map(Value::str).unwrap_or("");
            if obj != root {
                return error_msg(id, ERR_INVALID_PATH, "object does not exist", Some(obj));
            }
            all.extend(settings(&uo));
        }
        if let Err((param, msg)) = self.model.lock().unwrap().set(&all) {
            return error_msg(id, ERR_INVALID_VALUE, &msg, Some(&format!("{root}{param}")));
        }
        message(id, SET_RESP, |b| {
            b.msg(2, |r| {
                r.msg(4, |sr| {
                    sr.msg(1, |uor| {
                        uor.str(1, root).msg(2, |st| {
                            st.msg(2, |ok| {
                                ok.msg(1, |uir| {
                                    uir.str(1, root);
                                    for (k, v) in &all {
                                        uir.entry(3, k, v);
                                    }
                                });
                            });
                        });
                    });
                });
            });
        })
    }

    /// The Broker adds a row for each Controller subscription that
    /// reaches this object. Nothing else is creatable.
    fn add(&self, id: &str, g: &[u8]) -> Vec<u8> {
        let f = pb::fields(g).unwrap_or_default();
        let mut out: Vec<(String, Added)> = Vec::new();
        for co in pb::all(&f, 2) {
            let co = pb::fields(co.bytes()).unwrap_or_default();
            let path = pb::get(&co, 1).map(Value::str).unwrap_or("").to_string();
            let res = if path == SUBS {
                let params = settings(&co);
                let mut subs = self.subs.lock().unwrap();
                let instance = subs.iter().map(|s| s.instance).max().unwrap_or(0) + 1;
                let sub = Sub { instance, params };
                let sub_id = sub.get("ID").to_string();
                subs.push(sub);
                Ok((instance, sub_id))
            } else {
                Err(())
            };
            out.push((path, res));
        }
        message(id, ADD_RESP, |b| {
            b.msg(2, |r| {
                r.msg(5, |ar| {
                    for (path, res) in &out {
                        ar.msg(1, |cor| {
                            cor.str(1, path).msg(2, |st| match res {
                                Ok((instance, sub_id)) => {
                                    st.msg(2, |ok| {
                                        ok.str(1, &format!("{SUBS}{instance}."))
                                            .entry(3, "ID", sub_id);
                                    });
                                }
                                Err(()) => {
                                    st.msg(1, |e| {
                                        e.fixed32(1, ERR_NOT_CREATABLE)
                                            .str(2, "object is not creatable");
                                    });
                                }
                            });
                        });
                    }
                });
            });
        })
    }

    fn delete(&self, id: &str, g: &[u8]) -> Vec<u8> {
        let f = pb::fields(g).unwrap_or_default();
        let paths: Vec<String> = pb::all(&f, 2).map(|v| v.str().to_string()).collect();
        let mut out = Vec::new();
        for p in &paths {
            let mut subs = self.subs.lock().unwrap();
            let gone: Vec<String> = subs
                .iter()
                .map(|s| format!("{SUBS}{}.", s.instance))
                .filter(|k| p.starts_with(SUBS) && p.len() > SUBS.len() && matches(p, k))
                .collect();
            subs.retain(|s| !gone.contains(&format!("{SUBS}{}.", s.instance)));
            out.push((p.clone(), gone));
        }
        message(id, DELETE_RESP, |b| {
            b.msg(2, |r| {
                r.msg(6, |dr| {
                    for (p, affected) in &out {
                        dr.msg(1, |dor| {
                            dor.str(1, p).msg(2, |st| {
                                st.msg(2, |ok| {
                                    for a in affected {
                                        ok.str_item(1, a);
                                    }
                                });
                            });
                        });
                    }
                });
            });
        })
    }

    /// Sends an event to every subscription that asks for it. `name` is
    /// one of the schema's events, with its `!`.
    pub fn event(&self, name: &str, args: &[(&str, String)]) {
        let root = self.schema.root;
        let path = format!("{root}{name}");
        let wanted: Vec<String> = self
            .subs
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.wants("Event", &path))
            .map(|s| s.get("ID").to_string())
            .collect();
        for sub_id in wanted {
            let msg = message(&self.id(), NOTIFY, |b| {
                b.msg(1, |r| {
                    r.msg(8, |n| {
                        n.str(1, &sub_id).msg(3, |e| {
                            e.str(1, root).str(2, name);
                            for (k, v) in args {
                                e.entry(3, k, v);
                            }
                        });
                    });
                });
            });
            if let Err(e) = self.send(&msg) {
                eprintln!("{}: notify: {e}", self.schema.endpoint);
            }
        }
    }
}

/// Whether a RegisterResp body accepted every path.
fn registered(body: &[(u32, Value<'_>)]) -> Option<bool> {
    let resp = pb::fields(pb::get(body, 2)?.bytes()).ok()?;
    let rr = pb::fields(pb::get(&resp, 10)?.bytes()).ok()?;
    let mut all = true;
    for res in pb::all(&rr, 1) {
        let res = pb::fields(res.bytes()).ok()?;
        let st = pb::fields(pb::get(&res, 2)?.bytes()).ok()?;
        all &= pb::get(&st, 2).is_some();
    }
    Some(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requested_paths_match_objects_parameters_and_wildcards() {
        assert!(matches("Device.X_A_B.", "Device.X_A_B.CPUUsage"));
        assert!(matches("Device.X_A_B.CPUUsage", "Device.X_A_B.CPUUsage"));
        assert!(!matches("Device.X_A_B.CPU", "Device.X_A_B.CPUUsage"));
        assert!(matches(
            "Device.LocalAgent.Subscription.*.",
            "Device.LocalAgent.Subscription.3."
        ));
        assert!(!matches(
            "Device.LocalAgent.Subscription.*.",
            "Device.LocalAgent.Controller.3."
        ));
    }

    #[test]
    fn a_subscription_wants_its_events_only() {
        let sub = |enable: &str| Sub {
            instance: 1,
            params: vec![
                ("Enable".into(), enable.into()),
                ("NotifType".into(), "Event".into()),
                ("ReferenceList".into(), "Device.X_A_B.Sample!".into()),
            ],
        };
        assert!(sub("true").wants("Event", "Device.X_A_B.Sample!"));
        assert!(!sub("true").wants("ValueChange", "Device.X_A_B.Sample!"));
        assert!(!sub("true").wants("Event", "Device.X_A_B.Other!"));
        assert!(!sub("false").wants("Event", "Device.X_A_B.Sample!"));
    }
}
