use std::collections::BTreeMap;

pub type VersionVector = BTreeMap<String, u64>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VvOrdering {
    Equal,
    LocalDominates,
    RemoteDominates,
    Concurrent,
}

pub fn compare_vv(local: &VersionVector, remote: &VersionVector) -> VvOrdering {
    let mut local_gt = false;
    let mut remote_gt = false;

    for (k, &lv) in local {
        let rv = remote.get(k).copied().unwrap_or(0);
        if lv > rv {
            local_gt = true;
        } else if rv > lv {
            remote_gt = true;
        }
    }
    for (k, &rv) in remote {
        if !local.contains_key(k) && rv > 0 {
            remote_gt = true;
        }
    }

    match (local_gt, remote_gt) {
        (false, false) => VvOrdering::Equal,
        (true, false) => VvOrdering::LocalDominates,
        (false, true) => VvOrdering::RemoteDominates,
        (true, true) => VvOrdering::Concurrent,
    }
}

pub fn merge_vv(a: &VersionVector, b: &VersionVector) -> VersionVector {
    let mut out = a.clone();
    for (k, &v) in b {
        let e = out.entry(k.clone()).or_insert(0);
        if v > *e {
            *e = v;
        }
    }
    out
}

pub fn increment_vv(v: &VersionVector, device_id: &str) -> VersionVector {
    let mut out = v.clone();
    let e = out.entry(device_id.to_string()).or_insert(0);
    *e += 1;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_vector_ordering() {
        let mut a = VersionVector::new();
        a.insert("dev1".into(), 2);
        let mut b = VersionVector::new();
        b.insert("dev1".into(), 1);
        assert_eq!(compare_vv(&a, &b), VvOrdering::LocalDominates);
        assert_eq!(compare_vv(&b, &a), VvOrdering::RemoteDominates);

        b.insert("dev2".into(), 1);
        assert_eq!(compare_vv(&a, &b), VvOrdering::Concurrent);

        let merged = merge_vv(&a, &b);
        assert_eq!(merged.get("dev1"), Some(&2));
        assert_eq!(merged.get("dev2"), Some(&1));
    }
}
