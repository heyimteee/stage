use crate::*;

pub(crate) fn load_approval_by_id(
    path: &Path,
    id: &str,
    now_unix: u64,
) -> Result<stage_core::approvals::ApprovalRequest> {
    let requests = list_requests(path, None, None, now_unix)?;
    match requests.into_iter().find(|request| request.id == id) {
        Some(request) => Ok(request),
        None => {
            Err(stage_core::Error::Refused(vec![format!("approval request {id} not found")]).into())
        }
    }
}
