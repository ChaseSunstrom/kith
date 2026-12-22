//! `kith import`: Kubernetes manifests (and `helm template` output) as kith resources.
//!
//! Every field is taken out of the input as it is carried over, so what is left
//! at the end is exactly what was not: it goes in the report, by path.

use clap::Subcommand;
use kith_kube::{documents, translate};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

#[derive(Subcommand)]
pub enum Import {
    /// Print the kith resources Kubernetes manifests translate to; what could not be goes on stderr
    /// (exit 0: all of it translated, 1: something was left out, 2: unreadable input)
    K8s {
        /// YAML or JSON file, or `-` for stdin
        #[arg(short, long = "file", value_name = "PATH", required = true)]
        files: Vec<PathBuf>,
    },
    /// The same for a docker-compose file (`docker compose config` prints one with its variables filled in)
    Compose {
        /// A docker-compose.yml, or `-` for stdin
        file: PathBuf,
        #[arg(short, long)]
        namespace: Option<String>,
        /// The node that holds the volumes' directories
        #[arg(long)]
        node: Option<String>,
    },
    /// The same for containers made with `docker run`: what `docker inspect` says of them, run
    /// for the NAMEs, or saved (`docker inspect NAME... > FILE`, or piped to `-f -`). Each named
    /// volume gets a line on stderr that copies its files in once the resources are applied
    Docker {
        /// Containers, by name or id
        containers: Vec<String>,
        /// A saved `docker inspect` (JSON), or `-` for stdin, in place of NAMEs
        #[arg(short = 'f', long = "file", value_name = "PATH")]
        file: Option<PathBuf>,
        #[arg(short, long)]
        namespace: Option<String>,
        /// The node that holds the volumes' directories
        #[arg(long)]
        node: Option<String>,
    },
    /// The same for a Helm chart, rendered by the installed `helm template`
    Helm {
        /// A chart directory, archive or `repo/chart`
        chart: String,
        /// The release's name [default: the chart's directory or name]
        #[arg(long)]
        name: Option<String>,
        #[arg(short, long)]
        namespace: Option<String>,
        /// A YAML file of values over the chart's defaults; later ones win
        #[arg(short = 'f', long = "values", value_name = "FILE")]
        values: Vec<PathBuf>,
    },
}

/// A file's name and text; `-` is stdin.
/// ponytail: files and stdin only; a directory is an error, not a walk.
fn read(file: &Path) -> Result<(String, String), String> {
    if file.as_os_str() == "-" {
        let mut src = String::new();
        std::io::stdin()
            .read_to_string(&mut src)
            .map_err(|e| format!("error: stdin: {e}"))?;
        return Ok(("<stdin>".to_string(), src));
    }
    let src = std::fs::read_to_string(file).map_err(|e| format!("error: {}: {e}", file.display()))?;
    Ok((file.display().to_string(), src))
}

pub fn run(what: Import) -> Result<ExitCode, String> {
    // The docker volumes a container mounts, and the Volumes kith names them.
    let mut named = Vec::new();
    let mut copy_into = "default".to_string();
    let mut has_node = false;
    let (resources, report) = match what {
        Import::Docker {
            containers,
            file,
            namespace,
            node,
        } => {
            let (name, src) =
                match (&file, containers.is_empty()) {
                    (Some(file), true) => read(file)?,
                    (None, false) => ("docker inspect".to_string(), docker_inspect(&containers)?),
                    _ => return Err(
                        "error: name the containers to inspect, or give a saved `docker inspect` as -f FILE (not both)"
                            .into(),
                    ),
                };
            let (doc, volumes) =
                kith_kube::compose::from_docker(documents(&name, &src)?).map_err(|e| format!("error: {name}: {e}"))?;
            named = volumes;
            has_node = node.is_some();
            copy_into = namespace.clone().unwrap_or(copy_into);
            kith_kube::compose::translate(doc, namespace.as_deref(), node.as_deref())
        }
        Import::K8s { files } => {
            let mut objects = Vec::new();
            for file in files {
                let (name, src) = read(&file)?;
                objects.extend(documents(&name, &src)?);
            }
            translate(objects)
        }
        Import::Helm {
            chart,
            name,
            namespace,
            values,
        } => translate(documents("helm template", &helm(&chart, name, namespace, &values)?)?),
        Import::Compose { file, namespace, node } => {
            let (name, src) = read(&file)?;
            // kith's YAML has no anchors, aliases or merge keys, which compose files lean on.
            let docs = documents(&name, &src).map_err(|e| {
                if e.contains("not supported in kith YAML") {
                    format!("{e}\nerror: a compose file must be written out: `docker compose config` does")
                } else {
                    e
                }
            })?;
            // (More than one document is not one stack: nothing of it is dropped in silence.)
            let [doc] = <[_; 1]>::try_from(docs)
                .map_err(|docs| format!("error: {name}: {} documents in it: a compose file is one", docs.len()))?;
            kith_kube::compose::translate(doc, namespace.as_deref(), node.as_deref())
        }
    };
    let mut out = std::io::stdout();
    let mut written = Ok(());
    for (i, resource) in resources.iter().enumerate() {
        let separator = if i == 0 { "" } else { "---\n" };
        // A closed stdout (`| head`) ends the resources, not the report; any other failure to write
        // them is the import's failure, said after the report.
        if let Err(e) = write!(out, "{separator}{}", resource.to_yaml()) {
            if e.kind() != std::io::ErrorKind::BrokenPipe {
                written = Err(format!("writing the resources: {e}"));
            }
            break;
        }
    }
    if let Err(e) = std::io::Write::flush(&mut out) {
        if e.kind() != std::io::ErrorKind::BrokenPipe && written.is_ok() {
            written = Err(format!("writing the resources: {e}"));
        }
    }
    // A note is said, and is not a thing left out: it does not change the exit status.
    let (notes, report): (Vec<String>, Vec<String>) = report
        .into_iter()
        .partition(|l| l.starts_with(kith_kube::compose::NOTE));
    for line in notes.iter().chain(&report) {
        // The input is not trusted: a key with a newline in it would forge a line below, and an
        // escape would reach the terminal.
        let line: String = line
            .chars()
            .flat_map(|c| {
                if c.is_control() {
                    c.escape_default().collect()
                } else {
                    vec![c]
                }
            })
            .collect();
        let label = if line.starts_with(kith_kube::compose::NOTE) {
            ""
        } else {
            "not translated: "
        };
        eprintln!("{label}{line}");
    }
    // A volume that no Workload made here mounts (a refused mount, or a name two things make)
    // is not copied into: it would be a Volume nothing uses.
    let mounted = |kith: &str| {
        resources.iter().filter(|r| r.kind == "Workload").any(|r| {
            let containers = r.spec["template"]["containers"].as_array();
            containers.into_iter().flatten().any(|c| {
                let mounts = c["volumeMounts"].as_array();
                mounts.into_iter().flatten().any(|m| m["volume"] == kith)
            })
        })
    };
    // Without --node no Volume is made: there is nothing to copy into.
    // The docker volumes by the kith name they make: two of one name (`web_data`, `web-data`) are
    // one Volume that a copy of each would mix.
    let mut by_kith: std::collections::BTreeMap<&str, std::collections::BTreeSet<&str>> = Default::default();
    for (docker, kith) in named.iter().filter(|(_, kith)| has_node && mounted(kith)) {
        by_kith.entry(kith).or_default().insert(docker);
    }
    // The line is one to paste into a shell, and a saved inspect is not trusted: docker's own
    // volume names are these characters, a namespace's are these, and others get no line.
    let plain = |s: &str, more: &str| {
        s.starts_with(|c: char| c.is_ascii_alphanumeric())
            && s.chars().all(|c| c.is_ascii_alphanumeric() || more.contains(c))
    };
    for (kith, dockers) in by_kith {
        let escaped: Vec<String> = dockers.iter().map(|d| d.escape_default().to_string()).collect();
        if dockers.len() > 1 {
            eprintln!("volume {kith}: copy by hand: {} all map to it", escaped.join(", "));
        } else if !dockers.iter().all(|d| plain(d, "_.-")) || !plain(&copy_into, "-.") {
            eprintln!(
                "volume {kith}: its docker name or namespace has characters a name's does not: copy it in by hand"
            );
        } else {
            let docker = escaped[0].as_str();
            eprintln!(
                "volume {kith}: once applied, copy the docker volume's files in: \
                 docker run --rm -v {docker}:/v:ro busybox tar -C /v -c . | kith volume put {kith} - -n {copy_into}"
            );
        }
    }
    eprintln!("{} resources, {} things not translated", resources.len(), report.len());
    written?;
    Ok(ExitCode::from(u8::from(!report.is_empty())))
}

/// What `docker inspect` prints of the containers. No shell: the names go to docker as they are.
fn docker_inspect(names: &[String]) -> Result<String, String> {
    // A name that looks like a flag would be read by docker as one.
    if let Some(bad) = names.iter().find(|s| s.starts_with('-')) {
        return Err(format!("error: `{bad}` starts with `-`: it is not a container's name"));
    }
    let out = Command::new("docker")
        .args(["inspect", "--type", "container"])
        .args(names)
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "error: docker is not installed: pipe `docker inspect NAME... | kith import docker -f -` from where it is"
                    .to_string()
            } else {
                format!("error: running docker: {e}")
            }
        })?;
    if !out.status.success() {
        return Err(format!("error: docker inspect failed ({})", out.status));
    }
    String::from_utf8(out.stdout).map_err(|_| "error: docker inspect printed text that is not UTF-8".to_string())
}

/// What `helm template` prints. No shell: the arguments go to helm as they are.
fn helm(chart: &str, name: Option<String>, namespace: Option<String>, values: &[PathBuf]) -> Result<String, String> {
    // ponytail: the release is named for the chart's last path component (of where `.`
    // is, too), made a name Helm takes; `--name` overrides.
    let name = name.unwrap_or_else(|| {
        let full = std::fs::canonicalize(chart).ok();
        let full = full.as_deref().and_then(|full| full.to_str()).unwrap_or(chart);
        let last = full.trim_end_matches('/').rsplit('/').next().unwrap_or(full);
        let plain = |c: char| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        };
        let name: String = last.strip_suffix(".tgz").unwrap_or(last).chars().map(plain).collect();
        name.trim_matches('-').to_string()
    });
    // A name or chart that looks like a flag would be read by helm as one.
    if let Some(bad) = [&name, chart].into_iter().find(|s| s.starts_with('-')) {
        return Err(format!("error: `{bad}` starts with `-`: write ./{bad} for a path"));
    }
    let mut cmd = Command::new("helm");
    cmd.args(["template", &name, chart]);
    if let Some(ns) = namespace {
        cmd.args(["--namespace", &ns]);
    }
    for file in values {
        cmd.arg("-f").arg(file);
    }
    let out = cmd
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "error: helm is not installed: install it, or pipe `helm template ... | kith import k8s -f -`"
                    .to_string()
            } else {
                format!("error: running helm: {e}")
            }
        })?;
    if !out.status.success() {
        return Err(format!("error: helm template failed ({})", out.status));
    }
    String::from_utf8(out.stdout).map_err(|_| "error: helm template printed text that is not UTF-8".to_string())
}
