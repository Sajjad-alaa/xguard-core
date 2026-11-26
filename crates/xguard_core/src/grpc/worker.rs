use std::{
    collections::{
        HashSet, VecDeque,
        hash_map::{Entry, HashMap},
    },
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
    time::Instant,
};

use sqlx::{PgPool, query};
use tokio::sync::mpsc::UnboundedSender;
use tonic::{Request, Response, Status};
use xguard_common::{
    auth::claims::Claims,
    db::models::{AuthenticationKey, AuthenticationKeyType, User, YubiKey},
};
pub use xguard_proto::worker::JobStatus;
use xguard_proto::worker::{GetJobResponse, Worker, worker_service_server};

use super::{Job, JobResponse, WorkerDetail, WorkerInfo, WorkerState};
use crate::db::{AppEvent, HWKeyUserData};

impl WorkerInfo {
    /// Create new `Worker` instance.
    #[must_use]
    pub fn new() -> Self {
        Self {
            last_seen: Instant::now(),
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            jobs: Vec::new(),
        }
    }

    /// Update connectivity timer.
    pub fn refresh_status(&mut self) {
        self.last_seen = Instant::now();
    }

    /// Connectivity status.
    #[must_use]
    pub fn connected(&self) -> bool {
        self.last_seen.elapsed().as_secs() < 2
    }

    /// Return first availale Job.
    #[must_use]
    pub fn get_job(&self) -> Option<&Job> {
        self.jobs.first()
    }

    /// Set worker ip
    pub fn set_ip(&mut self, ip: IpAddr) {
        self.ip = ip;
    }

    /// Add Job.
    pub fn add_job(&mut self, job: Job) {
        self.jobs.push(job);
    }

    /// Remove Job with given id.
    pub fn remove_job_with_id(&mut self, job_id: u32) -> Option<Job> {
        if let Some(index) = self.jobs.iter().position(|job| job.id == job_id) {
            Some(self.jobs.remove(index))
        } else {
            None
        }
    }
}

impl Default for WorkerInfo {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkerState {
    /// Return initial state.
    #[must_use]
    pub fn new(webhook_tx: UnboundedSender<AppEvent>) -> Self {
        Self {
            current_job_id: 1,
            workers: HashMap::new(),
            job_status: HashMap::new(),
            webhook_tx,
            revoked_workers: HashSet::new(),
            revoked_order: VecDeque::new(),
        }
    }

    /// Return `true` on success.
    pub fn register_worker(&mut self, id: String) -> bool {
        if self.revoked_workers.contains(&id) {
            return false;
        }
        if let Entry::Vacant(entry) = self.workers.entry(id) {
            entry.insert(WorkerInfo::new());
            true
        } else {
            false
        }
    }

    /// Record a worker ID as revoked, bounded at [`super::MAX_REVOKED_WORKERS`].
    pub fn revoke_worker(&mut self, id: String) {
        if self.revoked_workers.insert(id.clone()) {
            if self.revoked_order.len() >= super::MAX_REVOKED_WORKERS
                && let Some(oldest) = self.revoked_order.pop_front()
            {
                self.revoked_workers.remove(&oldest);
            }
            self.revoked_order.push_back(id);
        }
    }

    #[must_use]
    pub fn is_revoked(&self, id: &str) -> bool {
        self.revoked_workers.contains(id)
    }

    /// Create a new job.
    /// Return job id.
    pub fn create_job(
        &mut self,
        worker_id: &str,
        first_name: String,
        last_name: String,
        email: String,
        username: String,
    ) -> u32 {
        if let Some(worker) = self.workers.get_mut(worker_id) {
            let id = self.current_job_id;
            self.current_job_id = id.wrapping_add(1);
            worker.add_job(Job {
                id,
                first_name,
                last_name,
                email,
                username,
            });
            id
        } else {
            0
        }
    }

    /// Remove a job for a given worker.
    pub fn remove_job(&mut self, id: &str, job_id: u32) -> Option<Job> {
        if let Some(worker) = self.workers.get_mut(id) {
            worker.refresh_status();
            worker.remove_job_with_id(job_id)
        } else {
            None
        }
    }

    /// Return the first available job.
    pub fn get_job(&mut self, id: &str, ip: IpAddr) -> Option<&Job> {
        if let Some(worker) = self.workers.get_mut(id) {
            worker.refresh_status();
            worker.set_ip(ip);
            worker.get_job()
        } else {
            None
        }
    }

    #[must_use]
    pub fn list_workers(&self) -> Vec<WorkerDetail> {
        let mut w = Vec::new();
        for (id, worker) in &self.workers {
            let workers = WorkerDetail {
                id: id.clone(),
                ip: worker.ip,
                connected: worker.connected(),
            };
            w.push(workers);
        }
        w
    }

    #[must_use]
    pub fn remove_worker(&mut self, id: &str) -> bool {
        let removed = self.workers.remove_entry(id).is_some();
        if removed {
            self.revoke_worker(id.to_owned());
        }
        removed
    }

    pub fn set_job_status(&mut self, status: JobStatus, username: String) {
        self.job_status.insert(
            status.job_id,
            JobResponse {
                success: status.success,
                serial: status.yubikey_serial,
                error: status.error,
                username,
            },
        );
    }

    #[must_use]
    pub fn get_job_status(&self, job_id: u32) -> Option<&JobResponse> {
        self.job_status.get(&job_id)
    }
}

pub struct WorkerServer {
    pool: PgPool,
    state: Arc<Mutex<WorkerState>>,
}

impl WorkerServer {
    #[must_use]
    pub fn new(pool: PgPool, state: Arc<Mutex<WorkerState>>) -> Self {
        Self { pool, state }
    }
}

fn authorize_worker<T>(
    request: &Request<T>,
    requested_id: &str,
    state: &WorkerState,
) -> Result<(), Status> {
    let claims = request
        .extensions()
        .get::<Claims>()
        .ok_or_else(|| Status::unauthenticated("Missing worker claims"))?;
    if claims.client_id.is_empty() {
        return Err(Status::unauthenticated("Worker token is missing worker_id"));
    }
    if state.is_revoked(&claims.client_id) {
        return Err(Status::unauthenticated("Worker token revoked"));
    }
    if claims.client_id != requested_id {
        return Err(Status::permission_denied("Worker ID mismatch"));
    }
    Ok(())
}

#[tonic::async_trait]
impl worker_service_server::WorkerService for WorkerServer {
    async fn register_worker(&self, request: Request<Worker>) -> Result<Response<()>, Status> {
        let mut state = self.state.lock().unwrap();
        authorize_worker(&request, &request.get_ref().id, &state)?;
        let message = request.into_inner();
        if state.register_worker(String::from(&message.id)) {
            debug!("Added worker with id: {}", message.id);
            Ok(Response::new(()))
        } else {
            Err(Status::already_exists("Worker already registered"))
        }
    }

    async fn get_job(&self, request: Request<Worker>) -> Result<Response<GetJobResponse>, Status> {
        let ip = request
            .remote_addr()
            .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |addr| addr.ip());
        let mut state = self.state.lock().unwrap();
        authorize_worker(&request, &request.get_ref().id, &state)?;
        let message = request.into_inner();
        if let Some(job) = state.get_job(&message.id, ip) {
            Ok(Response::new(GetJobResponse {
                first_name: job.first_name.clone(),
                last_name: job.last_name.clone(),
                email: job.email.clone(),
                job_id: job.id,
            }))
        } else {
            Err(Status::not_found("No more jobs"))
        }
    }

    async fn set_job_done(&self, request: Request<JobStatus>) -> Result<Response<()>, Status> {
        // Mutex manipulation is done explicitly in a separate block to avoid compiler errors
        // https://github.com/rust-lang/rust/issues/57478
        let (message, username): (JobStatus, Option<String>) = {
            let mut state = self.state.lock().unwrap();
            authorize_worker(&request, &request.get_ref().id, &state)?;
            let message = request.into_inner();
            info!(
                "Marking job {} on worker {} as done.",
                message.job_id, message.id
            );
            // Remove job from worker
            let job = state.remove_job(&message.id, message.job_id);
            let username = if let Some(job_done) = job {
                state.set_job_status(message.clone(), job_done.username.clone());
                if message.success {
                    state
                        .webhook_tx
                        .send(AppEvent::HWKeyProvision(HWKeyUserData {
                            username: job_done.username.clone(),
                            email: job_done.email.clone(),
                            ssh_key: message.ssh_key.clone(),
                            pgp_key: message.public_key.clone(),
                            serial: message.yubikey_serial.clone(),
                        }))
                        .expect("Failed to send event.");
                }
                Some(job_done.username)
            } else {
                None
            };
            (message, username)
        };

        if let Some(username) = username
            && message.success
        {
            match User::find_by_username(&self.pool, &username).await {
                // TODO: Create respectable Authentication KEYS and Add yubikey entry to DB table "yubikey"
                Ok(Some(user)) => {
                    // create yubikey
                    // FIXME: pass name from user input this is temporary solution
                    let yubi_count_res = query!(
                        "SELECT COUNT(*) FROM \"yubikey\" WHERE user_id = $1",
                        user.id
                    )
                    .fetch_one(&self.pool)
                    .await
                    .map_err(|_| Status::internal("Failed to count keys"))?;
                    // FIXME: names may collide
                    let name = match yubi_count_res.count {
                        Some(count) => {
                            let name = format!("YubiKey {}", count + 1);
                            name
                        }
                        None => "YubiKey".to_owned(),
                    };
                    let new_yubi = YubiKey::new(name, message.yubikey_serial, user.id)
                        .save(&self.pool)
                        .await
                        .map_err(|_| Status::internal("Failed to save YubiKey"))?;
                    let key_id = new_yubi.id;
                    let ssh = AuthenticationKey::new(
                        user.id,
                        message.ssh_key,
                        None,
                        AuthenticationKeyType::Ssh,
                        Some(key_id),
                    );
                    let gpg = AuthenticationKey::new(
                        user.id,
                        message.public_key,
                        None,
                        AuthenticationKeyType::Gpg,
                        Some(key_id),
                    );
                    ssh.save(&self.pool)
                        .await
                        .map_err(|_| Status::internal("Failed to save auth key"))?;
                    gpg.save(&self.pool)
                        .await
                        .map_err(|_| Status::internal("Failed to save auth key"))?;
                }
                Ok(None) => info!("User {username} not found"),
                Err(err) => error!("Error {err}"),
            }
        }

        Ok(Response::new(()))
    }
}
