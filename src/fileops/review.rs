//! Both passes run in the confined file worker. Only a patch and a precondition
//! cross back to the UI. Recompute the approved bytes from the original request.
use super::*;
use sha2::{Digest, Sha256};
use std::io::{Seek, SeekFrom};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Approval {
    pub digest: String,
    pub selected: Vec<bool>,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Preview {
    pub path: String,
    pub patch: String,
    pub count: usize,
    pub digest: String,
}

fn display_line(patch: &mut String, sign: char, s: &str) {
    patch.push(sign);
    patch.push_str(
        &s.trim_end_matches('\n')
            .replace('\\', "\\\\")
            .replace('\r', "\\r")
            .replace('\t', "\\t"),
    );
    if !s.ends_with('\n') {
        patch.push_str(" [no newline]")
    }
    patch.push('\n');
}

// Each contiguous change is independently selectable. Context is display-only,
// so overlapping context never duplicates bytes in a partially approved file.
fn plan(old: &str, new: &str, selected: Option<&[bool]>) -> (String, usize, String) {
    let before = old.split_inclusive('\n').collect::<Vec<_>>();
    let after = new.split_inclusive('\n').collect::<Vec<_>>();
    let ops = diff_lines(&before, &after);
    let mut patch = String::new();
    let mut result = String::new();
    let (mut a, mut b, mut count) = (1, 1, 0);
    let mut rest = ops.as_slice();
    let mut preceding = 0usize;
    while let Some(op) = rest.first() {
        if let DiffOp::Equal(s) = op {
            preceding = (preceding + 1).min(2);
            result.push_str(s);
            a += 1;
            b += 1;
            rest = &rest[1..];
            continue;
        }
        let end = rest
            .iter()
            .position(|o| matches!(o, DiffOp::Equal(_)))
            .unwrap_or(rest.len());
        let (changes, tail) = rest.split_at(end);
        rest = tail;
        let removed = changes
            .iter()
            .filter(|o| matches!(o, DiffOp::Delete(_)))
            .count();
        let added = end - removed;
        let following = tail
            .iter()
            .take(2)
            .take_while(|op| matches!(op, DiffOp::Equal(_)))
            .count();
        let context = preceding + following;
        patch.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            a - preceding,
            removed + context,
            b - preceding,
            added + context
        ));
        for s in &before[a - 1 - preceding..a - 1] {
            display_line(&mut patch, ' ', s);
        }
        preceding = 0;
        let accept = selected
            .and_then(|v| v.get(count))
            .copied()
            .unwrap_or(false);
        count += 1;
        for op in changes {
            let (insert, s) = match op {
                DiffOp::Delete(s) => (false, *s),
                DiffOp::Insert(s) => (true, *s),
                _ => unreachable!(),
            };
            if insert == accept {
                result.push_str(s)
            }
            display_line(&mut patch, if insert { '+' } else { '-' }, s);
        }
        for op in &tail[..following] {
            if let DiffOp::Equal(s) = op {
                display_line(&mut patch, ' ', s);
            }
        }
        a += removed;
        b += added;
    }
    (patch, count, result)
}

pub(super) fn run(
    req: &FileRequest,
    approval: Option<Approval>,
    out: &mut impl Write,
) -> Result<(), String> {
    const LIMIT: usize = 256 * 1024;
    let path = match req {
        FileRequest::Edit(r) => &r.path,
        FileRequest::Write(r) => &r.path,
        FileRequest::EnsureLine(r) => &r.path,
        _ => return Err("unsupported review".into()),
    };
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(approval.is_some());
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut old = String::new();
    let mut hash = Sha256::new();
    let mut file = match opts.open(path) {
        Ok(mut f) => {
            let meta = f.metadata().map_err(|e| e.to_string())?;
            if !meta.is_file() {
                return Err("review requires a regular file".into());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                hash.update(meta.dev().to_le_bytes());
                hash.update(meta.ino().to_le_bytes());
            }
            hash.update(b"existing");
            (&mut f)
                .take(LIMIT as u64 + 1)
                .read_to_string(&mut old)
                .map_err(|e| e.to_string())?;
            Some(f)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.to_string()),
    };
    let check = |s: &str| {
        if s.len() > LIMIT
            || s.chars()
                .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
        {
            Err("review requires text up to 256 KiB")
        } else {
            Ok(())
        }
    };
    check(&old)?;
    hash.update(old.as_bytes());
    let digest = format!("{:x}", hash.finalize());
    if approval.as_ref().is_some_and(|a| a.digest != digest) {
        return Err("file changed since preview, request a new review".into());
    }
    let new = match req {
        FileRequest::Write(r) => r.content.clone(),
        FileRequest::Edit(r) if file.is_some() => {
            apply(&old, r).map_err(|e| e.to_string())?.content
        }
        FileRequest::EnsureLine(r) if file.is_none() && r.state == LineState::Absent => {
            String::new()
        }
        FileRequest::EnsureLine(r) if file.is_some() || r.create => {
            ensure_line(&old, r)?.content.unwrap_or_else(|| old.clone())
        }
        _ => return Err("file does not exist".into()),
    };
    check(&new)?;
    let (mut patch, mut count, result) =
        plan(&old, &new, approval.as_ref().map(|a| a.selected.as_slice()));
    if count == 0 && file.is_none() && matches!(req, FileRequest::Write(_)) {
        patch = "@@ -0,0 +0,0 @@ create empty file\n".into();
        count = 1;
    }
    if patch.len() > 512 * 1024
        || patch.lines().count() > 10000
        || patch.lines().any(|line| line.len() > 16384)
    {
        return Err("review too large, split the edit".into());
    }
    let Some(approval) = approval else {
        return serde_json::to_writer(
            out,
            &Preview {
                path: path.clone(),
                patch,
                count,
                digest,
            },
        )
        .map_err(|e| e.to_string());
    };
    if approval.selected.len() != count || !approval.selected.contains(&true) {
        return Err("no approved changes".into());
    }
    if let Some(f) = file.as_mut() {
        f.seek(SeekFrom::Start(0))
            .and_then(|_| f.write_all(result.as_bytes()))
            .and_then(|_| f.set_len(result.len() as u64))
            .map_err(|e| e.to_string())?;
    } else {
        if matches!(req, FileRequest::Write(_)) {
            create_parents(path).map_err(|(_, e)| e.to_string())?;
        }
        std::fs::File::create_new(path)
            .and_then(|mut f| f.write_all(result.as_bytes()))
            .map_err(|e| e.to_string())?;
    }
    let accepted = approval.selected.iter().filter(|&&b| b).count();
    let diff = compute_unified_diff(path, &old, &result, 3, 40).map(|(_, _, s)| s);
    emit_worker_output(
        true,
        format!("Applied {accepted}/{count} reviewed hunks to {path}\n"),
        diff,
        Some(true),
        None,
        out,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_preserves_unselected_bytes() {
        let (patch, n, result) = plan("a\r\nx\nb", "A\nx\nB\n", Some(&[false, true]));
        assert_eq!(n, 2);
        assert!(patch.contains("[no newline]"));
        assert_eq!(result, "a\r\nx\nB\n");
    }
    #[test]
    fn approved_creation_and_ensure_line_use_the_same_worker_protocol() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dir/file");
        let name = path.display().to_string();
        for (request, expected) in [
            (
                FileRequest::Write(WriteRequest {
                    path: name.clone(),
                    ..Default::default()
                }),
                "",
            ),
            (
                FileRequest::EnsureLine(EnsureLineRequest {
                    path: name.clone(),
                    line: Some("added".into()),
                    ..Default::default()
                }),
                "added\n",
            ),
        ] {
            let call = |approval| {
                let bytes = serde_json::to_vec(&FileRequest::Review {
                    request: Box::new(request.clone()),
                    approval,
                })
                .unwrap();
                let mut stdout = vec![];
                let mut stderr = vec![];
                assert_eq!(
                    super::super::run(&mut bytes.as_slice(), &mut stdout, &mut stderr),
                    0,
                    "{}",
                    String::from_utf8_lossy(&stderr)
                );
                stdout
            };
            let p: Preview = serde_json::from_slice(&call(None)).unwrap();
            assert_eq!(p.count, 1);
            let output: WorkerOutput = serde_json::from_slice(&call(Some(Approval {
                digest: p.digest,
                selected: vec![true],
            })))
            .unwrap();
            assert_eq!(output.changed, Some(true));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), expected);
        }
    }
    #[test]
    fn preview_does_not_write_and_stale_approval_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dir/new");
        let req = FileRequest::Write(WriteRequest {
            path: path.display().to_string(),
            content: "new".into(),
            expected_sha256: None,
            structured_output: true,
        });
        let mut buf = vec![];
        run(&req, None, &mut buf).unwrap();
        let p: Preview = serde_json::from_slice(&buf).unwrap();
        assert!(!path.parent().unwrap().exists());
        std::fs::create_dir(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "other").unwrap();
        assert!(run(
            &req,
            Some(Approval {
                digest: p.digest,
                selected: vec![true]
            }),
            &mut buf
        )
        .is_err());
        assert_eq!(std::fs::read_to_string(path).unwrap(), "other");
    }
}
