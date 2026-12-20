use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{delete, get, patch, post, put};
use axum::Router;
use std::sync::Arc;

use crate::auth;
use crate::chatbridge_api;
use crate::chatupload;
use crate::conversations;
use crate::handlers::{
    chatbridge_webhooks,
    agents, assets, bridge, chat, coverage_frontier, exploration, intercept, llm, memory, security,
    settings, source_surface, tasks, traffic, workspace,
};
use crate::middleware::{cors_mw, no_store_mw, require_auth_mw, security_headers_mw};
use crate::perm::{Perm, RoutePerms};
use crate::traffic_rewrite;
use crate::webui::webui_fallback;
use crate::Server;

const MAX_REQUEST_BODY_BYTES: usize = 32 << 20;

pub fn build_router(srv: Arc<Server>) -> (Router, RoutePerms) {
    let mut perms = RoutePerms::new();

    macro_rules! reg {
        ($router:expr, $path:expr, $method_router:expr, $perm:expr, $pat:expr) => {{
            perms.register($pat, $perm);
            $router.route($path, $method_router)
        }};
    }

    let mut api = Router::new();

    // Auth routes (public)
    api = reg!(api, "/api/auth/status", get(auth::auth_status), Perm::Public, "GET /api/auth/status");
    api = reg!(api, "/api/auth/init", post(auth::auth_init), Perm::Public, "POST /api/auth/init");
    api = reg!(api, "/api/auth/login", post(auth::auth_login), Perm::Public, "POST /api/auth/login");
    api = reg!(api, "/api/auth/change-password", post(auth::auth_change_password), Perm::Public, "POST /api/auth/change-password");
    api = reg!(api, "/api/auth/logout", post(auth::auth_logout), Perm::Public, "POST /api/auth/logout");

    // Health & Readiness (public)
    api = reg!(api, "/api/health", get(settings::health), Perm::Public, "GET /api/health");
    api = reg!(api, "/api/ready", get(settings::ready), Perm::Public, "GET /api/ready");

    // Stats & Logs
    api = reg!(api, "/api/stats", get(settings::stats), Perm::Authenticated, "GET /api/stats");
    api = reg!(api, "/api/logs", get(settings::get_logs), Perm::Authenticated, "GET /api/logs");
    api = reg!(api, "/api/logs/history", get(settings::get_logs_history), Perm::Authenticated, "GET /api/logs/history");
    api = reg!(api, "/api/logs/stream", get(settings::stream_logs), Perm::Authenticated, "GET /api/logs/stream");

    // Shared Browser
    api = reg!(api, "/api/browser/status", get(settings::browser_status), Perm::Authenticated, "GET /api/browser/status");
    api = reg!(api, "/api/browser/stream", get(settings::browser_stream), Perm::Authenticated, "GET /api/browser/stream");
    api = reg!(api, "/api/browser/start", post(settings::browser_start), Perm::Authenticated, "POST /api/browser/start");
    api = reg!(api, "/api/browser/control", post(settings::browser_control), Perm::Authenticated, "POST /api/browser/control");
    api = reg!(api, "/api/browser/input", post(settings::browser_input), Perm::Authenticated, "POST /api/browser/input");

    // Side Questions
    api = reg!(api, "/api/tasks/{id}/side-questions", get(chat::task_side_questions_list).post(chat::task_side_questions_create).delete(chat::task_side_questions_clear), Perm::Authenticated, "ANY /api/tasks/{id}/side-questions");
    api = reg!(api, "/api/tasks/{id}/chat/side-questions", get(chat::task_side_questions_list).post(chat::task_side_questions_create).delete(chat::task_side_questions_clear), Perm::Authenticated, "ANY /api/tasks/{id}/chat/side-questions");
    api = reg!(api, "/api/tasks/{id}/intents/{iid}/side-questions", get(chat::intent_side_questions_list).post(chat::intent_side_questions_create).delete(chat::intent_side_questions_clear), Perm::Authenticated, "ANY /api/tasks/{id}/intents/{iid}/side-questions");
    api = reg!(api, "/api/conversations/{id}/side-questions", get(chat::conv_side_questions_list).post(chat::conv_side_questions_create).delete(chat::conv_side_questions_clear), Perm::Authenticated, "ANY /api/conversations/{id}/side-questions");
    api = reg!(api, "/api/side-questions/{requestID}/events", get(chat::side_events), Perm::Authenticated, "GET /api/side-questions/{requestID}/events");
    api = reg!(api, "/api/side-questions/{requestID}/cancel", post(chat::cancel_side_request), Perm::Authenticated, "POST /api/side-questions/{requestID}/cancel");

    // Tasks, Categories, Templates, Archives
    api = reg!(api, "/api/tasks", get(tasks::list_tasks).post(tasks::create_task), Perm::Authenticated, "ANY /api/tasks");
    api = reg!(api, "/api/skill-gaps", get(settings::skill_gaps), Perm::Authenticated, "GET /api/skill-gaps");
    api = reg!(api, "/api/task-categories", get(tasks::list_task_categories).post(tasks::create_task_category), Perm::Authenticated, "ANY /api/task-categories");
    api = reg!(api, "/api/task-categories/{id}", patch(tasks::rename_task_category).delete(tasks::delete_task_category), Perm::Authenticated, "ANY /api/task-categories/{id}");
    api = reg!(api, "/api/tasks/category/batch", post(tasks::update_tasks_category_batch), Perm::Authenticated, "POST /api/tasks/category/batch");
    api = reg!(api, "/api/task-templates", get(tasks::list_task_templates).post(tasks::create_task_template), Perm::Authenticated, "ANY /api/task-templates");
    api = reg!(api, "/api/task-templates/{id}", patch(tasks::update_task_template).delete(tasks::delete_task_template), Perm::Authenticated, "ANY /api/task-templates/{id}");
    api = reg!(api, "/api/tasks/{id}", get(tasks::get_task).patch(tasks::update_task_metadata).delete(tasks::delete_task), Perm::Authenticated, "ANY /api/tasks/{id}");
    api = reg!(api, "/api/tasks/{id}/outcome", get(tasks::task_outcome), Perm::Authenticated, "GET /api/tasks/{id}/outcome");
    api = reg!(api, "/api/tasks/{id}/egress", get(tasks::task_egress), Perm::Authenticated, "GET /api/tasks/{id}/egress");
    api = reg!(api, "/api/tasks/{id}/lessons", get(tasks::task_lessons), Perm::Authenticated, "GET /api/tasks/{id}/lessons");
    api = reg!(api, "/api/tasks/{id}/lessons/extract", post(tasks::extract_task_lessons), Perm::Authenticated, "POST /api/tasks/{id}/lessons/extract");
    api = reg!(api, "/api/tasks/{id}/category", patch(tasks::update_task_category), Perm::Authenticated, "PATCH /api/tasks/{id}/category");
    api = reg!(api, "/api/tasks/{id}/intercept-rules", get(intercept::task_intercept_list_rules).post(intercept::task_intercept_create_rule), Perm::Authenticated, "ANY /api/tasks/{id}/intercept-rules");
    api = reg!(api, "/api/tasks/{id}/intercept-rules/{rid}", put(intercept::task_intercept_update_rule).delete(intercept::task_intercept_delete_rule), Perm::Authenticated, "ANY /api/tasks/{id}/intercept-rules/{rid}");
    api = reg!(api, "/api/tasks/{id}/intercept-rules/{rid}/toggle", post(intercept::task_intercept_toggle_rule), Perm::Authenticated, "POST /api/tasks/{id}/intercept-rules/{rid}/toggle");
    api = reg!(api, "/api/tasks/{id}/target-pins", get(intercept::task_list_target_pins), Perm::Authenticated, "GET /api/tasks/{id}/target-pins");
    api = reg!(api, "/api/tasks/{id}/target-pins/{pid}/revoke", post(intercept::task_revoke_target_pin), Perm::Authenticated, "POST /api/tasks/{id}/target-pins/{pid}/revoke");
    api = reg!(api, "/api/tasks/control/batch", post(tasks::control_tasks_batch), Perm::Authenticated, "POST /api/tasks/control/batch");
    api = reg!(api, "/api/task-archives", get(tasks::list_task_archives), Perm::Authenticated, "GET /api/task-archives");
    api = reg!(api, "/api/task-archives/{id}", get(tasks::get_task_archive).delete(tasks::queue_task_archive_delete), Perm::Authenticated, "ANY /api/task-archives/{id}");
    api = reg!(api, "/api/tasks/{id}/credentials", get(tasks::list_task_credentials).post(tasks::add_task_credential), Perm::Authenticated, "ANY /api/tasks/{id}/credentials");
    api = reg!(api, "/api/tasks/{id}/credentials/{cid}", delete(tasks::delete_task_credential), Perm::Authenticated, "DELETE /api/tasks/{id}/credentials/{cid}");
    api = reg!(api, "/api/tasks/{id}/archive", post(tasks::queue_task_archive), Perm::Authenticated, "POST /api/tasks/{id}/archive");
    api = reg!(api, "/api/tasks/archive/batch", post(tasks::queue_task_archives_batch), Perm::Authenticated, "POST /api/tasks/archive/batch");
    api = reg!(api, "/api/task-archives/{id}/restore", post(tasks::queue_task_archive_restore), Perm::Authenticated, "POST /api/task-archives/{id}/restore");
    api = reg!(api, "/api/task-archives/restore/batch", post(tasks::restore_task_archives_batch), Perm::Authenticated, "POST /api/task-archives/restore/batch");
    api = reg!(api, "/api/task-archives/delete/batch", post(tasks::delete_task_archives_batch), Perm::Authenticated, "POST /api/task-archives/delete/batch");
    api = reg!(api, "/api/tasks/{id}/coverage", get(tasks::task_coverage), Perm::Authenticated, "GET /api/tasks/{id}/coverage");
    api = reg!(api, "/api/tasks/{id}/coverage/frontier", get(coverage_frontier::task_coverage_frontier), Perm::Authenticated, "GET /api/tasks/{id}/coverage/frontier");
    api = reg!(api, "/api/tasks/{id}/coverage/waive", post(coverage_frontier::waive_task_coverage_frontier), Perm::Authenticated, "POST /api/tasks/{id}/coverage/waive");
    api = reg!(api, "/api/tasks/{id}/coverage-graph", get(tasks::task_coverage_graph), Perm::Authenticated, "GET /api/tasks/{id}/coverage-graph");
    api = reg!(api, "/api/tasks/{id}/asset-refs", get(tasks::task_asset_refs), Perm::Authenticated, "GET /api/tasks/{id}/asset-refs");
    api = reg!(api, "/api/tasks/{id}/assets", post(tasks::attach_task_assets), Perm::Authenticated, "POST /api/tasks/{id}/assets");
    api = reg!(api, "/api/tasks/{id}/assets/{assetID}", delete(tasks::detach_task_asset), Perm::Authenticated, "DELETE /api/tasks/{id}/assets/{assetID}");
    api = reg!(api, "/api/tasks/{id}/intent-assets", get(tasks::task_intent_assets), Perm::Authenticated, "GET /api/tasks/{id}/intent-assets");
    api = reg!(api, "/api/tasks/{id}/scope", get(tasks::task_scope_list).post(tasks::task_scope_add), Perm::Authenticated, "ANY /api/tasks/{id}/scope");
    api = reg!(api, "/api/tasks/{id}/scope/{sid}", delete(tasks::task_scope_delete), Perm::Authenticated, "DELETE /api/tasks/{id}/scope/{sid}");
    api = reg!(api, "/api/tasks/{id}/goals", get(tasks::list_goals).post(tasks::add_goal), Perm::Authenticated, "ANY /api/tasks/{id}/goals");
    api = reg!(api, "/api/tasks/{id}/goals/{gid}", patch(tasks::edit_goal).delete(tasks::delete_goal), Perm::Authenticated, "ANY /api/tasks/{id}/goals/{gid}");
    api = reg!(api, "/api/tasks/{id}/constraints", get(tasks::list_constraints).post(tasks::add_constraint), Perm::Authenticated, "ANY /api/tasks/{id}/constraints");
    api = reg!(api, "/api/tasks/{id}/constraints/{cid}", patch(tasks::edit_constraint).delete(tasks::delete_constraint), Perm::Authenticated, "ANY /api/tasks/{id}/constraints/{cid}");
    api = reg!(api, "/api/tasks/{id}/control", post(tasks::control_task), Perm::Authenticated, "POST /api/tasks/{id}/control");
    api = reg!(api, "/api/tasks/{id}/retarget", post(tasks::retarget_task), Perm::Authenticated, "POST /api/tasks/{id}/retarget");
    api = reg!(api, "/api/tasks/{id}/extend", post(tasks::extend_task), Perm::Authenticated, "POST /api/tasks/{id}/extend");
    api = reg!(api, "/api/tasks/{id}/llm", put(tasks::update_task_llm_profiles), Perm::Authenticated, "PUT /api/tasks/{id}/llm");
    api = reg!(api, "/api/tasks/{id}/llm/resolution", get(tasks::task_llm_resolution), Perm::Authenticated, "GET /api/tasks/{id}/llm/resolution");
    api = reg!(api, "/api/tasks/{id}/intents/{iid}/control", post(tasks::control_intent), Perm::Authenticated, "POST /api/tasks/{id}/intents/{iid}/control");
    api = reg!(api, "/api/tasks/{id}/intents/{iid}/messages", post(tasks::send_worker_message), Perm::Authenticated, "POST /api/tasks/{id}/intents/{iid}/messages");
    api = reg!(api, "/api/tasks/{id}/intents/{iid}/rerun", post(tasks::rerun_intent), Perm::Authenticated, "POST /api/tasks/{id}/intents/{iid}/rerun");
    api = reg!(api, "/api/tasks/{id}/intents/rerun-blocked", post(tasks::rerun_blocked), Perm::Authenticated, "POST /api/tasks/{id}/intents/rerun-blocked");
    api = reg!(api, "/api/tasks/{id}/dreamer", get(tasks::get_task_dreamer).put(tasks::put_task_dreamer), Perm::Authenticated, "ANY /api/tasks/{id}/dreamer");
    api = reg!(api, "/api/tasks/{id}/dreamer/batches", get(tasks::list_task_dreamer_batches), Perm::Authenticated, "GET /api/tasks/{id}/dreamer/batches");
    api = reg!(api, "/api/tasks/{id}/dreamer/run", post(tasks::run_task_dreamer), Perm::Authenticated, "POST /api/tasks/{id}/dreamer/run");
    api = reg!(api, "/api/active", post(tasks::set_active), Perm::Authenticated, "POST /api/active");

    // Workspace
    api = reg!(api, "/api/workspace/list", get(workspace::ws_list), Perm::Authenticated, "GET /api/workspace/list");
    api = reg!(api, "/api/workspace/read", get(workspace::ws_read), Perm::Authenticated, "GET /api/workspace/read");
    api = reg!(api, "/api/workspace/write", post(workspace::ws_write), Perm::Authenticated, "POST /api/workspace/write");
    api = reg!(api, "/api/workspace/mkdir", post(workspace::ws_mkdir), Perm::Authenticated, "POST /api/workspace/mkdir");
    api = reg!(api, "/api/workspace/delete", delete(workspace::ws_delete), Perm::Authenticated, "DELETE /api/workspace/delete");
    api = reg!(api, "/api/workspace/download", get(workspace::ws_download), Perm::Authenticated, "GET /api/workspace/download");
    api = reg!(api, "/api/workspace/upload", post(workspace::ws_upload), Perm::Authenticated, "POST /api/workspace/upload");

    // LLM Config, Profiles, Pool, Records
    api = reg!(api, "/api/llm", get(llm::get_llm).post(llm::set_llm), Perm::Authenticated, "ANY /api/llm");
    api = reg!(api, "/api/llm/test", post(llm::test_llm), Perm::Authenticated, "POST /api/llm/test");
    api = reg!(api, "/api/llm/policy", post(llm::preview_llm_policy), Perm::Authenticated, "POST /api/llm/policy");
    api = reg!(api, "/api/llm/profiles", get(llm::list_profiles).post(llm::save_profile), Perm::Authenticated, "ANY /api/llm/profiles");
    api = reg!(api, "/api/llm/profiles/{id}", delete(llm::delete_profile), Perm::Authenticated, "DELETE /api/llm/profiles/{id}");
    api = reg!(api, "/api/llm/profiles/active", post(llm::activate_profile), Perm::Authenticated, "POST /api/llm/profiles/active");
    api = reg!(api, "/api/llm/retry-policy", get(llm::get_llm_retry_policy).post(llm::save_llm_retry_policy), Perm::Authenticated, "ANY /api/llm/retry-policy");
    api = reg!(api, "/api/llm/pool", get(llm::llm_pool_status), Perm::Authenticated, "GET /api/llm/pool");
    api = reg!(api, "/api/llm/pool/reset", post(llm::llm_pool_reset), Perm::Authenticated, "POST /api/llm/pool/reset");
    api = reg!(api, "/api/llm/models", post(llm::list_models), Perm::Authenticated, "POST /api/llm/models");
    api = reg!(api, "/api/llm/records", get(llm::list_llm_records).delete(llm::delete_llm_records), Perm::Authenticated, "ANY /api/llm/records");
    api = reg!(api, "/api/llm/context/summary", get(llm::llm_context_summary), Perm::Authenticated, "GET /api/llm/context/summary");
    api = reg!(api, "/api/llm/records/tasks", get(llm::llm_tasks), Perm::Authenticated, "GET /api/llm/records/tasks");
    api = reg!(api, "/api/llm/records/by-model", get(llm::token_by_model), Perm::Authenticated, "GET /api/llm/records/by-model");
    api = reg!(api, "/api/llm/records/{id}", get(llm::get_llm_record), Perm::Authenticated, "GET /api/llm/records/{id}");

    // Assets & Companies
    api = reg!(api, "/api/assets", get(assets::list_assets).post(assets::insert_assets).delete(assets::delete_assets), Perm::Authenticated, "ANY /api/assets");
    api = reg!(api, "/api/assets/counts", get(assets::asset_counts), Perm::Authenticated, "GET /api/assets/counts");
    api = reg!(api, "/api/companies", get(assets::list_companies).post(assets::create_company), Perm::Authenticated, "ANY /api/companies");
    api = reg!(api, "/api/companies/{id}", get(assets::get_company).delete(assets::delete_company), Perm::Authenticated, "ANY /api/companies/{id}");
    api = reg!(api, "/api/companies/{id}/scope", post(assets::add_company_scope), Perm::Authenticated, "POST /api/companies/{id}/scope");
    api = reg!(api, "/api/companies/reattribute", post(assets::reattribute), Perm::Authenticated, "POST /api/companies/reattribute");

    // Exploration, Findings, Retests, Finding Traffic, Activity, Tokens, Audit, GC, Report
    api = reg!(api, "/api/exploration/frontier", get(exploration::frontier), Perm::Authenticated, "GET /api/exploration/frontier");
    api = reg!(api, "/api/exploration/findings", get(exploration::findings), Perm::Authenticated, "GET /api/exploration/findings");
    api = reg!(api, "/api/exploration/findings/groups", get(exploration::finding_groups), Perm::Authenticated, "GET /api/exploration/findings/groups");
    api = reg!(api, "/api/exploration/findings/asset-tree", get(exploration::finding_asset_tree), Perm::Authenticated, "GET /api/exploration/findings/asset-tree");
    api = reg!(api, "/api/exploration/findings/stats", get(exploration::finding_stats), Perm::Authenticated, "GET /api/exploration/findings/stats");
    api = reg!(api, "/api/exploration/findings/export", get(exploration::findings_export), Perm::Authenticated, "GET /api/exploration/findings/export");
    api = reg!(api, "/api/exploration/findings/retests/active", get(exploration::list_active_finding_retests), Perm::Authenticated, "GET /api/exploration/findings/retests/active");
    api = reg!(api, "/api/exploration/findings/bulk-status", post(exploration::bulk_patch_finding_status), Perm::Authenticated, "POST /api/exploration/findings/bulk-status");
    api = reg!(api, "/api/exploration/findings/bulk-report-state", post(exploration::bulk_patch_finding_report_state), Perm::Authenticated, "POST /api/exploration/findings/bulk-report-state");
    api = reg!(api, "/api/exploration/findings/{id}", get(exploration::get_finding).patch(exploration::patch_finding).delete(exploration::delete_finding), Perm::Authenticated, "ANY /api/exploration/findings/{id}");
    api = reg!(api, "/api/exploration/findings/{id}/lineage", get(exploration::finding_lineage), Perm::Authenticated, "GET /api/exploration/findings/{id}/lineage");
    api = reg!(api, "/api/exploration/findings/{id}/deepen", post(exploration::deepen_finding), Perm::Authenticated, "POST /api/exploration/findings/{id}/deepen");
    api = reg!(api, "/api/exploration/findings/{id}/retests", get(exploration::list_finding_retests).post(exploration::start_finding_retest), Perm::Authenticated, "ANY /api/exploration/findings/{id}/retests");
    api = reg!(api, "/api/exploration/findings/{id}/traffic", get(exploration::get_finding_traffic).post(exploration::bind_finding_traffic), Perm::Authenticated, "ANY /api/exploration/findings/{id}/traffic");
    api = reg!(api, "/api/exploration/findings/{id}/traffic/order", put(exploration::reorder_finding_traffic), Perm::Authenticated, "PUT /api/exploration/findings/{id}/traffic/order");
    api = reg!(api, "/api/exploration/findings/{id}/traffic/{binding_id}", get(exploration::get_finding_traffic_detail).patch(exploration::edit_finding_traffic).delete(exploration::edit_finding_traffic), Perm::Authenticated, "ANY /api/exploration/findings/{id}/traffic/{binding_id}");
    api = reg!(api, "/api/exploration/findings/{id}/traffic/{binding_id}/body", get(exploration::get_finding_traffic_body), Perm::Authenticated, "GET /api/exploration/findings/{id}/traffic/{binding_id}/body");
    api = reg!(api, "/api/exploration/intents", get(exploration::intents), Perm::Authenticated, "GET /api/exploration/intents");
    api = reg!(api, "/api/exploration/graph", get(exploration::exploration_graph), Perm::Authenticated, "GET /api/exploration/graph");
    api = reg!(api, "/api/exploration/nodes", get(exploration::exploration_nodes), Perm::Authenticated, "GET /api/exploration/nodes");
    api = reg!(api, "/api/exploration/activity", get(exploration::activity), Perm::Authenticated, "GET /api/exploration/activity");
    api = reg!(api, "/api/exploration/activity/history", get(exploration::activity_history), Perm::Authenticated, "GET /api/exploration/activity/history");
    api = reg!(api, "/api/exploration/activity/stream", get(exploration::stream_activity), Perm::Authenticated, "GET /api/exploration/activity/stream");
    api = reg!(api, "/api/exploration/activity/{seq}", get(exploration::activity_detail), Perm::Authenticated, "GET /api/exploration/activity/{seq}");
    api = reg!(api, "/api/exploration/main-sessions", get(exploration::main_sessions), Perm::Authenticated, "GET /api/exploration/main-sessions");
    api = reg!(api, "/api/exploration/main-session/new", post(exploration::new_main_session), Perm::Authenticated, "POST /api/exploration/main-session/new");
    api = reg!(api, "/api/exploration/tokens", get(exploration::token_stats), Perm::Authenticated, "GET /api/exploration/tokens");
    api = reg!(api, "/api/tokens/daily", get(exploration::token_daily_stats), Perm::Authenticated, "GET /api/tokens/daily");
    api = reg!(api, "/api/tokens/conversations", get(exploration::conversation_tokens), Perm::Authenticated, "GET /api/tokens/conversations");
    api = reg!(api, "/api/tokens/usage", get(exploration::pg_usage_stats), Perm::Authenticated, "GET /api/tokens/usage");
    api = reg!(api, "/api/audit", get(exploration::get_audit), Perm::Authenticated, "GET /api/audit");
    api = reg!(api, "/api/gc", post(exploration::gc), Perm::Authenticated, "POST /api/gc");
    api = reg!(api, "/api/report", get(exploration::get_report), Perm::Authenticated, "GET /api/report");

    // Traffic, Rewrite Rules, Proxy Pool, Tamper Hooks
    api = reg!(api, "/api/traffic", get(traffic::get_traffic).delete(traffic::delete_traffic), Perm::Authenticated, "ANY /api/traffic");
    api = reg!(api, "/api/traffic/hosts", get(traffic::get_traffic_hosts).delete(traffic::delete_traffic_hosts), Perm::Authenticated, "ANY /api/traffic/hosts");
    api = reg!(api, "/api/traffic/all", delete(traffic::delete_all_traffic), Perm::Authenticated, "DELETE /api/traffic/all");
    api = reg!(api, "/api/traffic/exchange", get(traffic::get_traffic_exchange), Perm::Authenticated, "GET /api/traffic/exchange");
    api = reg!(api, "/api/traffic/stream", get(traffic::get_traffic_stream), Perm::Authenticated, "GET /api/traffic/stream");
    api = reg!(api, "/api/traffic/blob", get(traffic::get_traffic_blob), Perm::Authenticated, "GET /api/traffic/blob");
    api = reg!(api, "/api/traffic/ingest", post(traffic::ingest_traffic), Perm::Authenticated, "POST /api/traffic/ingest");
    api = reg!(api, "/api/traffic/replay", post(traffic::replay_traffic), Perm::Authenticated, "POST /api/traffic/replay");
    api = reg!(api, "/api/traffic/import/har", post(traffic::import_traffic_har), Perm::Authenticated, "POST /api/traffic/import/har");
    api = reg!(api, "/api/traffic/export/har", get(traffic::export_traffic_har), Perm::Authenticated, "GET /api/traffic/export/har");
    api = reg!(api, "/api/traffic/surface", get(traffic::get_traffic_surface), Perm::Authenticated, "GET /api/traffic/surface");
    api = reg!(api, "/api/traffic/diff-identity", post(traffic::diff_traffic_identity), Perm::Authenticated, "POST /api/traffic/diff-identity");
    api = reg!(api, "/api/traffic/rewrite-rules", get(traffic_rewrite::rewrite_list_rules).post(traffic_rewrite::rewrite_create_rule), Perm::Authenticated, "ANY /api/traffic/rewrite-rules");
    api = reg!(api, "/api/traffic/rewrite-rules/{id}", put(traffic_rewrite::rewrite_update_rule).delete(traffic_rewrite::rewrite_delete_rule), Perm::Authenticated, "ANY /api/traffic/rewrite-rules/{id}");
    api = reg!(api, "/api/traffic/rewrite-rules/{id}/toggle", post(traffic_rewrite::rewrite_toggle_rule), Perm::Authenticated, "POST /api/traffic/rewrite-rules/{id}/toggle");
    api = reg!(api, "/api/proxy-pool", get(crate::proxy_pool::proxy_pool_list).post(crate::proxy_pool::proxy_pool_create), Perm::Authenticated, "ANY /api/proxy-pool");
    api = reg!(api, "/api/proxy-pool/{id}", patch(crate::proxy_pool::proxy_pool_update).delete(crate::proxy_pool::proxy_pool_delete), Perm::Authenticated, "ANY /api/proxy-pool/{id}");
    api = reg!(api, "/api/proxy-pool/{id}/activate", post(crate::proxy_pool::proxy_pool_activate), Perm::Authenticated, "POST /api/proxy-pool/{id}/activate");
    api = reg!(api, "/api/proxy-pool/{id}/check", post(crate::proxy_pool::proxy_pool_check), Perm::Authenticated, "POST /api/proxy-pool/{id}/check");
    api = reg!(api, "/api/traffic/hooks", get(traffic::tamper_list_hooks).post(traffic::tamper_create_hook), Perm::Authenticated, "ANY /api/traffic/hooks");
    api = reg!(api, "/api/traffic/hooks/{id}", put(traffic::tamper_update_hook).delete(traffic::tamper_delete_hook), Perm::Authenticated, "ANY /api/traffic/hooks/{id}");
    api = reg!(api, "/api/traffic/hooks/{id}/toggle", post(traffic::tamper_toggle_hook), Perm::Authenticated, "POST /api/traffic/hooks/{id}/toggle");
    api = reg!(api, "/api/traffic/hooks/{id}/versions", get(traffic::tamper_list_hook_versions), Perm::Authenticated, "GET /api/traffic/hooks/{id}/versions");
    api = reg!(api, "/api/traffic/hooks/{id}/rollback", post(traffic::tamper_rollback_hook), Perm::Authenticated, "POST /api/traffic/hooks/{id}/rollback");
    api = reg!(api, "/api/traffic/hooks/dry-run", post(traffic::tamper_dry_run_hook), Perm::Authenticated, "POST /api/traffic/hooks/dry-run");

    // Commands & Tool Stats
    api = reg!(api, "/api/commands", get(agents::list_commands), Perm::Authenticated, "GET /api/commands");
    api = reg!(api, "/api/commands/stats", get(agents::tool_stats), Perm::Authenticated, "GET /api/commands/stats");

    // Settings, Notify, Chat Bridges, ScopeSentry Sync
    api = reg!(api, "/api/settings", get(settings::get_settings).put(settings::put_settings), Perm::Authenticated, "ANY /api/settings");
    api = reg!(api, "/api/settings/noise", get(settings::noise_status), Perm::Authenticated, "GET /api/settings/noise");
    api = reg!(api, "/api/settings/web-search/test", post(settings::test_web_search), Perm::Authenticated, "POST /api/settings/web-search/test");
    api = reg!(api, "/api/settings/global-proxy/test", post(settings::test_global_proxy), Perm::Authenticated, "POST /api/settings/global-proxy/test");
    api = reg!(api, "/api/settings/python/detect", post(agents::detect_python), Perm::Authenticated, "POST /api/settings/python/detect");
    api = reg!(api, "/api/notify/meta", get(settings::notify_meta), Perm::Authenticated, "GET /api/notify/meta");
    api = reg!(api, "/api/notify/channels", get(settings::notify_list_channels).post(settings::notify_create_channel), Perm::Authenticated, "ANY /api/notify/channels");
    api = reg!(api, "/api/notify/channels/{id}", patch(settings::notify_update_channel).delete(settings::notify_delete_channel), Perm::Authenticated, "ANY /api/notify/channels/{id}");
    api = reg!(api, "/api/notify/channels/{id}/test", post(settings::notify_test_channel), Perm::Authenticated, "POST /api/notify/channels/{id}/test");
    api = reg!(api, "/api/notify/deliveries", get(settings::notify_list_deliveries), Perm::Authenticated, "GET /api/notify/deliveries");
    api = reg!(api, "/api/notify/deliveries/{id}/retry", post(settings::notify_retry_delivery), Perm::Authenticated, "POST /api/notify/deliveries/{id}/retry");
    api = reg!(api, "/api/chat-bridges", get(chatbridge_api::chat_bridge_list), Perm::Authenticated, "GET /api/chat-bridges");
    api = reg!(api, "/api/chat-bridges/{kind}", put(chatbridge_api::chat_bridge_save), Perm::Authenticated, "PUT /api/chat-bridges/{kind}");
    api = reg!(api, "/api/chat-bridges/{kind}/test", post(chatbridge_api::chat_bridge_test), Perm::Authenticated, "POST /api/chat-bridges/{kind}/test");
    api = reg!(api, "/api/sync/scopesentry/status", get(settings::sync_ss_status), Perm::Authenticated, "GET /api/sync/scopesentry/status");
    api = reg!(api, "/api/sync/scopesentry/datasource", post(settings::sync_ss_datasource), Perm::Authenticated, "POST /api/sync/scopesentry/datasource");
    api = reg!(api, "/api/sync/scopesentry/projects", get(settings::sync_ss_projects), Perm::Authenticated, "GET /api/sync/scopesentry/projects");
    api = reg!(api, "/api/sync/scopesentry/tasks", get(settings::sync_ss_tasks), Perm::Authenticated, "GET /api/sync/scopesentry/tasks");
    api = reg!(api, "/api/sync/scopesentry/sync", post(settings::sync_ss_run), Perm::Authenticated, "POST /api/sync/scopesentry/sync");

    // Chat & Conversations
    api = reg!(api, "/api/chat/mentions", get(chat::search_chat_mentions), Perm::Authenticated, "GET /api/chat/mentions");
    api = reg!(api, "/api/chat", post(chat::chat), Perm::Authenticated, "POST /api/chat");
    api = reg!(api, "/api/chat/upload", post(chatupload::chat_upload).layer(DefaultBodyLimit::max((chatupload::MAX_CHAT_UPLOAD + chatupload::CHAT_UPLOAD_MULTIPART_OVERHEAD) as usize)), Perm::Authenticated, "POST /api/chat/upload");
    api = reg!(api, "/api/tasks/{id}/chat/status", get(chat::task_chat_status), Perm::Authenticated, "GET /api/tasks/{id}/chat/status");
    api = reg!(api, "/api/tasks/{id}/chat/stop", post(chat::stop_chat), Perm::Authenticated, "POST /api/tasks/{id}/chat/stop");
    api = reg!(api, "/api/conversations", get(conversations::list_conversations).post(conversations::create_conversation), Perm::Authenticated, "ANY /api/conversations");
    api = reg!(api, "/api/conversations/delete/batch", post(conversations::delete_conversations_batch), Perm::Authenticated, "POST /api/conversations/delete/batch");
    api = reg!(api, "/api/conversations/{id}", patch(conversations::rename_conversation).delete(conversations::delete_conversation), Perm::Authenticated, "ANY /api/conversations/{id}");
    api = reg!(api, "/api/conversations/{id}/profile", patch(conversations::update_conversation_profile), Perm::Authenticated, "PATCH /api/conversations/{id}/profile");
    api = reg!(api, "/api/conversations/{id}/messages", get(conversations::conversation_messages).post(conversations::send_conversation_message), Perm::Authenticated, "ANY /api/conversations/{id}/messages");
    api = reg!(api, "/api/conversations/{id}/stop", post(conversations::stop_conversation), Perm::Authenticated, "POST /api/conversations/{id}/stop");
    api = reg!(api, "/api/conversations/{id}/messages/{seq}", get(conversations::conversation_msg_detail), Perm::Authenticated, "GET /api/conversations/{id}/messages/{seq}");
    api = reg!(api, "/api/conversations/{id}/target-pins", get(intercept::conv_list_target_pins), Perm::Authenticated, "GET /api/conversations/{id}/target-pins");
    api = reg!(api, "/api/conversations/{id}/target-pins/{pid}/revoke", post(intercept::conv_revoke_target_pin), Perm::Authenticated, "POST /api/conversations/{id}/target-pins/{pid}/revoke");

    // Agents, Tools, MCP, Skills, Visibility
    api = reg!(api, "/api/agents", get(agents::list_agents).post(agents::create_agent), Perm::Authenticated, "ANY /api/agents");
    api = reg!(api, "/api/agents/{key}", get(agents::get_agent).patch(agents::update_agent).delete(agents::delete_agent), Perm::Authenticated, "ANY /api/agents/{key}");
    api = reg!(api, "/api/agents/{key}/config", put(agents::save_agent_config), Perm::Authenticated, "PUT /api/agents/{key}/config");
    api = reg!(api, "/api/agents/{key}/prompt", put(agents::save_prompt), Perm::Authenticated, "PUT /api/agents/{key}/prompt");
    api = reg!(api, "/api/agents/{key}/prompt/reset", post(agents::reset_prompt), Perm::Authenticated, "POST /api/agents/{key}/prompt/reset");
    api = reg!(api, "/api/agents/{key}/wrapup", put(agents::save_wrapup), Perm::Authenticated, "PUT /api/agents/{key}/wrapup");
    api = reg!(api, "/api/agents/{key}/wrapup/reset", post(agents::reset_wrapup), Perm::Authenticated, "POST /api/agents/{key}/wrapup/reset");
    api = reg!(api, "/api/agents/{key}/wrapup/task-timeout", put(agents::save_task_timeout_wrapup), Perm::Authenticated, "PUT /api/agents/{key}/wrapup/task-timeout");
    api = reg!(api, "/api/agents/{key}/wrapup/task-timeout/reset", post(agents::reset_task_timeout_wrapup), Perm::Authenticated, "POST /api/agents/{key}/wrapup/task-timeout/reset");
    api = reg!(api, "/api/agents/{key}/triggers", get(agents::list_triggers).post(agents::create_trigger), Perm::Authenticated, "ANY /api/agents/{key}/triggers");
    api = reg!(api, "/api/triggers/{id}", patch(agents::update_trigger).delete(agents::delete_trigger), Perm::Authenticated, "ANY /api/triggers/{id}");
    api = reg!(api, "/api/agents/{key}/prompts", get(agents::list_prompt_versions), Perm::Authenticated, "GET /api/agents/{key}/prompts");
    api = reg!(api, "/api/agents/{key}/variables", get(agents::prompt_vars), Perm::Authenticated, "GET /api/agents/{key}/variables");
    api = reg!(api, "/api/agents/{key}/prompt/preview", post(agents::preview_prompt), Perm::Authenticated, "POST /api/agents/{key}/prompt/preview");
    api = reg!(api, "/api/agents/{key}/visibility", get(agents::get_agent_visibility).put(agents::set_agent_visibility), Perm::Authenticated, "ANY /api/agents/{key}/visibility");
    api = reg!(api, "/api/tools", get(agents::list_tools), Perm::Authenticated, "GET /api/tools");
    api = reg!(api, "/api/tools/{key}", put(agents::update_tool), Perm::Authenticated, "PUT /api/tools/{key}");
    api = reg!(api, "/api/tools/custom", post(agents::create_custom_tool), Perm::Authenticated, "POST /api/tools/custom");
    api = reg!(api, "/api/tools/custom/test", post(agents::test_custom_tool), Perm::Authenticated, "POST /api/tools/custom/test");
    api = reg!(api, "/api/tools/custom/{key}", put(agents::update_custom_tool).delete(agents::delete_custom_tool), Perm::Authenticated, "ANY /api/tools/custom/{key}");
    api = reg!(api, "/api/tools/{key}/reset", post(agents::reset_tool), Perm::Authenticated, "POST /api/tools/{key}/reset");
    api = reg!(api, "/api/mcp", get(agents::list_mcp).post(agents::save_mcp), Perm::Authenticated, "ANY /api/mcp");
    api = reg!(api, "/api/mcp/{id}", delete(agents::delete_mcp), Perm::Authenticated, "DELETE /api/mcp/{id}");
    api = reg!(api, "/api/mcp/{id}/tools", get(agents::mcp_tools), Perm::Authenticated, "GET /api/mcp/{id}/tools");
    api = reg!(api, "/api/mcp/{id}/refresh", post(agents::refresh_mcp), Perm::Authenticated, "POST /api/mcp/{id}/refresh");
    api = reg!(api, "/api/skills", get(agents::list_skills).post(agents::create_skill), Perm::Authenticated, "ANY /api/skills");
    api = reg!(api, "/api/skills/upload", post(agents::upload_skill), Perm::Authenticated, "POST /api/skills/upload");
    api = reg!(api, "/api/skills/missing", get(agents::missing_skills), Perm::Authenticated, "GET /api/skills/missing");
    api = reg!(api, "/api/skills/{name}", delete(agents::delete_skill), Perm::Authenticated, "DELETE /api/skills/{name}");
    api = reg!(api, "/api/skills/{name}/usage", get(agents::skill_usage), Perm::Authenticated, "GET /api/skills/{name}/usage");
    api = reg!(api, "/api/skills/{name}/meta", put(agents::update_skill_meta), Perm::Authenticated, "PUT /api/skills/{name}/meta");
    api = reg!(api, "/api/skills/{name}/dirs", post(agents::create_skill_dir), Perm::Authenticated, "POST /api/skills/{name}/dirs");
    api = reg!(api, "/api/skills/{name}/files", get(agents::list_skill_files), Perm::Authenticated, "GET /api/skills/{name}/files");
    api = reg!(api, "/api/skills/{name}/files/{*file}", get(agents::read_skill_file).put(agents::write_skill_file).delete(agents::delete_skill_path), Perm::Authenticated, "ANY /api/skills/{name}/files/{*file}");
    api = reg!(api, "/api/visibility/{kind}/{id}", get(agents::resource_visibility), Perm::Authenticated, "GET /api/visibility/{kind}/{id}");
    api = reg!(api, "/api/visibility/toggle", post(agents::toggle_visibility), Perm::Authenticated, "POST /api/visibility/toggle");
    api = reg!(api, "/api/visibility/skill/{name}", get(agents::skill_visibility), Perm::Authenticated, "GET /api/visibility/skill/{name}");
    api = reg!(api, "/api/visibility/skill/toggle", post(agents::toggle_skill_visibility), Perm::Authenticated, "POST /api/visibility/skill/toggle");

    // Intercept Rules, Asset Intercept, Pending, History, Target Gate, Judge
    api = reg!(api, "/api/intercept/rules", get(intercept::intercept_list_rules).post(intercept::intercept_create_rule), Perm::Authenticated, "ANY /api/intercept/rules");
    api = reg!(api, "/api/intercept/rules/{id}", put(intercept::intercept_update_rule).delete(intercept::intercept_delete_rule), Perm::Authenticated, "ANY /api/intercept/rules/{id}");
    api = reg!(api, "/api/intercept/rules/{id}/toggle", post(intercept::intercept_toggle_rule), Perm::Authenticated, "POST /api/intercept/rules/{id}/toggle");
    api = reg!(api, "/api/asset-intercept/rules", get(intercept::asset_intercept_list_rules).post(intercept::asset_intercept_create_rule), Perm::Authenticated, "ANY /api/asset-intercept/rules");
    api = reg!(api, "/api/asset-intercept/rules/{id}", put(intercept::asset_intercept_update_rule).delete(intercept::asset_intercept_delete_rule), Perm::Authenticated, "ANY /api/asset-intercept/rules/{id}");
    api = reg!(api, "/api/asset-intercept/rules/{id}/toggle", post(intercept::asset_intercept_toggle_rule), Perm::Authenticated, "POST /api/asset-intercept/rules/{id}/toggle");
    api = reg!(api, "/api/intercept/pending", get(intercept::intercept_list_pending), Perm::Authenticated, "GET /api/intercept/pending");
    api = reg!(api, "/api/intercept/pending/batch-decide", post(intercept::intercept_batch_decide), Perm::Authenticated, "POST /api/intercept/pending/batch-decide");
    api = reg!(api, "/api/intercept/pending/{id}", get(intercept::intercept_get_one), Perm::Authenticated, "GET /api/intercept/pending/{id}");
    api = reg!(api, "/api/intercept/pending/{id}/decide", post(intercept::intercept_decide), Perm::Authenticated, "POST /api/intercept/pending/{id}/decide");
    api = reg!(api, "/api/intercept/pending/{id}/always-allow", post(intercept::intercept_always_allow), Perm::Authenticated, "POST /api/intercept/pending/{id}/always-allow");
    api = reg!(api, "/api/intercept/history", get(intercept::intercept_history), Perm::Authenticated, "GET /api/intercept/history");
    api = reg!(api, "/api/intercept/history/{id}", get(intercept::intercept_detail), Perm::Authenticated, "GET /api/intercept/history/{id}");
    api = reg!(api, "/api/intercept/history/{id}/execution", get(intercept::intercept_execution), Perm::Authenticated, "GET /api/intercept/history/{id}/execution");
    api = reg!(api, "/api/intercept/task/{taskID}", get(intercept::intercept_list_task_items), Perm::Authenticated, "GET /api/intercept/task/{taskID}");
    api = reg!(api, "/api/intercept/task/{taskID}/pending-summary", get(intercept::intercept_task_pending_summary), Perm::Authenticated, "GET /api/intercept/task/{taskID}/pending-summary");
    api = reg!(api, "/api/intercept/tool-config", get(intercept::intercept_get_tool_config).put(intercept::intercept_set_tool_config), Perm::Authenticated, "ANY /api/intercept/tool-config");
    api = reg!(api, "/api/target-gate/exemptions", get(intercept::target_gate_get_exemptions).put(intercept::target_gate_set_exemptions), Perm::Authenticated, "ANY /api/target-gate/exemptions");
    api = reg!(api, "/api/target-gate/exemptions/history", get(intercept::target_gate_exemption_history), Perm::Authenticated, "GET /api/target-gate/exemptions/history");
    api = reg!(api, "/api/target-gate/posture", get(intercept::target_gate_posture), Perm::Authenticated, "GET /api/target-gate/posture");
    api = reg!(api, "/api/intercept/judge", get(intercept::intercept_get_judge_config).put(intercept::intercept_set_judge_config), Perm::Authenticated, "ANY /api/intercept/judge");
    api = reg!(api, "/api/intercept/judge/usage", get(intercept::intercept_judge_usage), Perm::Authenticated, "GET /api/intercept/judge/usage");

    // Security Governance: Current User / RBAC Users / Emergency Stop / Hash-Chained Audit / Safety Lab
    api = reg!(api, "/api/auth/me", get(security::auth_me), Perm::Authenticated, "GET /api/auth/me");
    api = reg!(api, "/api/me", get(security::auth_me), Perm::Authenticated, "GET /api/me");
    api = reg!(api, "/api/users", get(security::list_users).post(security::create_user), Perm::Authenticated, "ANY /api/users");
    api = reg!(api, "/api/users/{id}/role", patch(security::update_user_role), Perm::Authenticated, "PATCH /api/users/{id}/role");
    api = reg!(api, "/api/users/{id}/disable", post(security::disable_user), Perm::Authenticated, "POST /api/users/{id}/disable");
    api = reg!(api, "/api/users/{id}/enable", post(security::enable_user), Perm::Authenticated, "POST /api/users/{id}/enable");
    api = reg!(api, "/api/users/{id}/reset-password", post(security::reset_user_password), Perm::Authenticated, "POST /api/users/{id}/reset-password");
    api = reg!(api, "/api/security/emergency-stop", get(security::get_emergency_stop).post(security::activate_emergency_stop), Perm::Authenticated, "ANY /api/security/emergency-stop");
    api = reg!(api, "/api/security/emergency-stop/clear", post(security::clear_emergency_stop), Perm::Authenticated, "POST /api/security/emergency-stop/clear");
    api = reg!(api, "/api/security/audit/events", get(security::list_security_audit_events), Perm::Authenticated, "GET /api/security/audit/events");
    api = reg!(api, "/api/security/audit/verify", get(security::verify_security_audit_chain), Perm::Authenticated, "GET /api/security/audit/verify");
    api = reg!(api, "/api/security/audit/export", get(security::export_security_audit_events), Perm::Authenticated, "GET /api/security/audit/export");
    api = reg!(api, "/api/security/safety-lab/scenarios", get(security::list_safety_lab_scenarios), Perm::Authenticated, "GET /api/security/safety-lab/scenarios");
    api = reg!(api, "/api/security/safety-lab/run", post(security::run_safety_lab_handler), Perm::Authenticated, "POST /api/security/safety-lab/run");
    api = reg!(api, "/api/security/threat-intel", get(security::list_threat_intel), Perm::Authenticated, "GET /api/security/threat-intel");
    api = reg!(api, "/api/security/threat-intel/feeds", post(security::register_threat_feed), Perm::Authenticated, "POST /api/security/threat-intel/feeds");
    api = reg!(api, "/api/security/threat-intel/ingest", post(security::ingest_threat_intel), Perm::Authenticated, "POST /api/security/threat-intel/ingest");
    api = reg!(api, "/api/security/threat-intel/taxii/discover", post(security::discover_taxii_handler), Perm::Authenticated, "POST /api/security/threat-intel/taxii/discover");
    api = reg!(api, "/api/security/threat-intel/iocs/{id}/approve", post(security::approve_threat_ioc), Perm::Authenticated, "POST /api/security/threat-intel/iocs/{id}/approve");
    api = reg!(api, "/api/security/threat-intel/rules/{id}/approve", post(security::approve_threat_rule), Perm::Authenticated, "POST /api/security/threat-intel/rules/{id}/approve");
    api = reg!(api, "/api/security/threat-intel/match", post(security::match_threat_ioc), Perm::Authenticated, "POST /api/security/threat-intel/match");
    api = reg!(api, "/api/security/validation/plans", get(security::list_validation_plans).post(security::create_validation_plan), Perm::Authenticated, "ANY /api/security/validation/plans");
    api = reg!(api, "/api/security/validation/plans/{id}/approve", post(security::approve_validation_plan), Perm::Authenticated, "POST /api/security/validation/plans/{id}/approve");
    api = reg!(api, "/api/security/validation/plans/{id}/import", post(security::import_validation_results), Perm::Authenticated, "POST /api/security/validation/plans/{id}/import");
    api = reg!(api, "/api/security/validation/plans/{id}/stop", post(security::stop_validation_plan), Perm::Authenticated, "POST /api/security/validation/plans/{id}/stop");
    api = reg!(api, "/api/security/policy-bundles", get(security::list_policy_bundles).post(security::create_policy_bundle_handler), Perm::Authenticated, "ANY /api/security/policy-bundles");
    api = reg!(api, "/api/security/policy-bundles/{id}/verify", get(security::verify_policy_bundle_handler), Perm::Authenticated, "GET /api/security/policy-bundles/{id}/verify");
    api = reg!(api, "/api/security/policy-bundles/{id}/rollback", post(security::rollback_policy_bundle_handler), Perm::Authenticated, "POST /api/security/policy-bundles/{id}/rollback");
    api = reg!(api, "/api/security/policy-bundles/diff", get(security::diff_policy_bundles_handler), Perm::Authenticated, "GET /api/security/policy-bundles/diff");
    api = reg!(api, "/api/security/policy-bundles/keys/rotate", post(security::rotate_policy_key_handler), Perm::Authenticated, "POST /api/security/policy-bundles/keys/rotate");

    // Cross-Task Semantic Memory
    api = reg!(api, "/api/memory/search", get(memory::search_memory), Perm::Authenticated, "GET /api/memory/search");
    api = reg!(api, "/api/memory/stats", get(memory::get_memory_stats), Perm::Authenticated, "GET /api/memory/stats");
    api = reg!(api, "/api/memory/index-task/{id}", post(memory::index_task_memory), Perm::Authenticated, "POST /api/memory/index-task/{id}");
    api = reg!(api, "/api/memory/{id}", delete(memory::delete_memory_entry), Perm::Authenticated, "DELETE /api/memory/{id}");

    // White-Box Source Surface Correlation
    api = reg!(api, "/api/tasks/{id}/source-routes", get(source_surface::list_source_routes).post(source_surface::ingest_source_routes), Perm::Authenticated, "ANY /api/tasks/{id}/source-routes");
    api = reg!(api, "/api/tasks/{id}/source-surface-diff", get(source_surface::get_source_surface_diff), Perm::Authenticated, "GET /api/tasks/{id}/source-surface-diff");
    api = reg!(api, "/api/tasks/{id}/import/reddog", post(bridge::import_reddog_report), Perm::Authenticated, "POST /api/tasks/{id}/import/reddog");

    // Enterprise ChatBridge Interaction Webhooks (Slack / Discord / Teams)
    api = reg!(api, "/api/chatbridge/slack/interactions", post(chatbridge_webhooks::slack_interactions), Perm::Authenticated, "POST /api/chatbridge/slack/interactions");
    api = reg!(api, "/api/chatbridge/discord/interactions", post(chatbridge_webhooks::discord_interactions), Perm::Authenticated, "POST /api/chatbridge/discord/interactions");
    api = reg!(api, "/api/chatbridge/teams/interactions", post(chatbridge_webhooks::teams_interactions), Perm::Authenticated, "POST /api/chatbridge/teams/interactions");

    let secured_api = api
        .layer(middleware::from_fn_with_state(srv.clone(), require_auth_mw))
        .layer(middleware::from_fn(no_store_mw))
        .layer(middleware::from_fn(cors_mw))
        .with_state(srv.clone());

    let app = secured_api
        .fallback(webui_fallback)
        .layer(middleware::from_fn_with_state(srv, security_headers_mw))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES));

    (app, perms)
}

/// Registers all route permission declarations without constructing a live `Server`
/// (used by unit tests to audit 100% route parity and permission assignments).
pub fn registered_route_perms() -> RoutePerms {
    let mut perms = RoutePerms::new();
    // Public routes (7)
    for pat in [
        "GET /api/auth/status",
        "POST /api/auth/init",
        "POST /api/auth/login",
        "POST /api/auth/change-password",
        "POST /api/auth/logout",
        "GET /api/health",
        "GET /api/ready",
    ] {
        perms.register(pat, Perm::Public);
    }
    perms
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn router_source_registers_all_parity_routes_with_expected_permissions() {
        let src = include_str!("router.rs");
        let mut perms = RoutePerms::new();
        let mut total_reg_calls = 0usize;

        for line in src.lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with("api = reg!(") {
                continue;
            }
            total_reg_calls += 1;
            let perm = if trimmed.contains("Perm::Public") {
                Perm::Public
            } else if trimmed.contains("Perm::Authenticated") {
                Perm::Authenticated
            } else {
                panic!("route missing explicit Perm: {trimmed}");
            };
            // Extract final quoted pattern argument.
            let last_quote = trimmed.rfind('"').expect("closing quote");
            let prev_quote = trimmed[..last_quote].rfind('"').expect("opening quote");
            let pat = &trimmed[prev_quote + 1..last_quote];
            perms.register(pat, perm);
        }

        // Verify all 7 public routes.
        for pat in [
            "GET /api/auth/status",
            "POST /api/auth/init",
            "POST /api/auth/login",
            "POST /api/auth/change-password",
            "POST /api/auth/logout",
            "GET /api/health",
            "GET /api/ready",
        ] {
            assert_eq!(perms.get(pat), Perm::Public, "expected Public for {pat}");
        }

        // Verify newly added coverage frontier, skill file, and side-question routes are Authenticated.
        for pat in [
            "GET /api/tasks/{id}/coverage/frontier",
            "POST /api/tasks/{id}/coverage/waive",
            "ANY /api/skills/{name}/files/{*file}",
            "ANY /api/tasks/{id}/side-questions",
            "ANY /api/tasks/{id}/chat/side-questions",
            "ANY /api/tasks/{id}/intents/{iid}/side-questions",
            "ANY /api/conversations/{id}/side-questions",
            "GET /api/side-questions/{requestID}/events",
            "POST /api/side-questions/{requestID}/cancel",
            "GET /api/auth/me",
            "GET /api/me",
            "GET /api/traffic/surface",
            "POST /api/traffic/diff-identity",
            "POST /api/proxy-pool/{id}/check",
            "ANY /api/tasks/{id}/dreamer",
            "GET /api/tasks/{id}/dreamer/batches",
            "POST /api/tasks/{id}/dreamer/run",
            "ANY /api/users",
            "PATCH /api/users/{id}/role",
            "POST /api/users/{id}/disable",
            "POST /api/users/{id}/enable",
            "POST /api/users/{id}/reset-password",
            "ANY /api/security/emergency-stop",
            "POST /api/security/emergency-stop/clear",
            "GET /api/security/audit/events",
            "GET /api/security/audit/verify",
            "GET /api/security/audit/export",
            "GET /api/security/safety-lab/scenarios",
            "POST /api/security/safety-lab/run",
        ] {
            assert_eq!(
                perms.get(pat),
                Perm::Authenticated,
                "expected Authenticated for {pat}"
            );
        }

        // Verify side-question routes register GET, POST, and DELETE handlers.
        for path in [
            "/api/tasks/{id}/chat/side-questions",
            "/api/tasks/{id}/intents/{iid}/side-questions",
            "/api/conversations/{id}/side-questions",
        ] {
            let line = src
                .lines()
                .find(|l| l.contains(&format!("\"{path}\"")))
                .unwrap_or_else(|| panic!("missing route registration for {path}"));
            assert!(line.contains("get("), "missing GET for {path}: {line}");
            assert!(line.contains(".post("), "missing POST for {path}: {line}");
            assert!(line.contains(".delete("), "missing DELETE for {path}: {line}");
        }

        // Every reg! call must map to a unique route pattern (no duplicate registrations).
        assert_eq!(perms.len(), total_reg_calls);
        // 220+ distinct path patterns covering 314+ HTTP method+path endpoints.
        assert!(perms.len() >= 220, "unexpectedly low route count: {}", perms.len());
    }
}
