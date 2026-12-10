use apex_db::DB;
use std::collections::BTreeSet;
use std::io::Write;

#[derive(Debug, Default)]
pub struct EgressGuardScope {
    pub domains: BTreeSet<String>,
    pub cidrs: BTreeSet<String>,
}

impl EgressGuardScope {
    pub fn render<W: Write>(&self, mut out: W) -> std::io::Result<()> {
        for c in &self.cidrs {
            writeln!(out, "{c}")?;
        }
        for d in &self.domains {
            writeln!(out, "{d}")?;
        }
        Ok(())
    }
}

pub async fn export_egress_guard_scope(
    db: &DB,
    task_ids: &[i64],
) -> anyhow::Result<EgressGuardScope> {
    let mut scope = EgressGuardScope::default();
    let ids: Vec<i64> = if task_ids.is_empty() {
        let rows: Vec<(i64,)> = sqlx::query_as(
            "SELECT id FROM tasks WHERE status NOT IN ('done', 'completed', 'cancelled', 'archived')",
        )
        .fetch_all(&db.pool)
        .await?;
        rows.into_iter().map(|(id,)| id).collect()
    } else {
        task_ids.to_vec()
    };

    for tid in ids {
        let grants = db.task_egress_grants(tid).await?;
        for g in grants {
            let val = g.value.trim().to_string();
            if val.is_empty() {
                continue;
            }
            if g.kind == "cidr" || g.kind == "ip" {
                scope.cidrs.insert(val);
            } else {
                scope.domains.insert(val);
            }
        }
    }
    Ok(scope)
}
