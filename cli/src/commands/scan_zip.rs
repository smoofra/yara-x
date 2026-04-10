use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

use anyhow::Context;
use clap::{Arg, ArgAction, ArgMatches, Command, arg, value_parser};
use yansi::Color::{Cyan, Yellow};
use yansi::Paint;
use yara_x::{Rules, Scanner};

use crate::commands::{
    compile_rules, compilation_args, path_with_namespace_parser,
};
use crate::config::Config;

pub fn scan_zip() -> Command {
    super::command("scan-zip")
        .about("Scan files inside a ZIP archive")
        .arg(
            Arg::new("[NAMESPACE:]RULES_PATH")
                .required(true)
                .help("Path to a YARA source file or directory (optionally prefixed with a namespace)")
                .value_parser(path_with_namespace_parser)
                .action(ArgAction::Append),
        )
        .arg(
            arg!(<ZIP_PATH>)
                .help("Path to the ZIP file to scan")
                .value_parser(value_parser!(PathBuf)),
        )
        .args(itertools::merge(compilation_args(), [
            arg!(-C --"compiled-rules")
                .help("Indicate that RULES_PATH is a file with compiled rules"),
            arg!(-s --"print-strings" [N])
                .help("Print matching patterns")
                .default_missing_value("120")
                .require_equals(true)
                .value_parser(value_parser!(usize)),
            arg!(-a --"timeout" <SECONDS>)
                .help("Abort scanning after the given number of seconds")
                .value_parser(value_parser!(u64).range(1..)),
        ]))
}

pub fn exec_scan_zip(args: &ArgMatches, config: &Config) -> anyhow::Result<()> {
    let rules_path = args
        .get_many::<(Option<String>, PathBuf)>("[NAMESPACE:]RULES_PATH")
        .unwrap();

    let zip_path = args.get_one::<PathBuf>("ZIP_PATH").unwrap();
    let compiled_rules = args.get_flag("compiled-rules");
    let print_strings = args.get_one::<usize>("print-strings").cloned();
    let timeout = args
        .get_one::<u64>("timeout")
        .map(|t| std::time::Duration::from_secs(*t));

    let rules = if compiled_rules {
        let (_, rules_file_path) = rules_path
            .into_iter()
            .next()
            .expect("RULES_PATH is required");
        let file = File::open(rules_file_path)
            .with_context(|| format!("can not open {:?}", rules_file_path))?;
        Rules::deserialize_from(file)?
    } else {
        compile_rules(rules_path, args, config)?
    };

    let mut scanner = Scanner::new(&rules);

    if let Some(timeout) = timeout {
        scanner.set_timeout(timeout);
    }

    let file = File::open(zip_path)
        .with_context(|| format!("can not open {:?}", zip_path))?;

    let mut archive = zip::ZipArchive::new(file)
        .with_context(|| format!("{:?} is not a valid ZIP file", zip_path))?;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        if entry.is_dir() {
            continue;
        }

        let name = entry.name().to_string();
        let mut buf = Vec::with_capacity(entry.size() as usize);

        if let Err(err) = entry.read_to_end(&mut buf) {
            eprintln!(
                "{} skipping {}: {}",
                "warning:".paint(Yellow).bold(),
                name,
                err
            );
            continue;
        }

        // Drop the ZipFile borrow before calling scanner.scan(), which takes
        // a mutable reference to the scanner.
        drop(entry);

        let results = scanner
            .scan(&buf)
            .with_context(|| format!("scanning {}", name))?;

        for rule in results.matching_rules() {
            let mut line = format!(
                "{} {}::{}",
                rule.identifier().paint(Cyan).bold(),
                zip_path.display(),
                name,
            );

            if let Some(limit) = print_strings {
                for pattern in rule.patterns() {
                    for m in pattern.matches() {
                        let data = m.data();
                        let shown = &data[..data.len().min(limit)];
                        let hex: String = shown
                            .iter()
                            .flat_map(|b| b.escape_ascii())
                            .map(|c| c as char)
                            .collect();
                        line.push_str(&format!(
                            "\n{:#x}:{}:{}: {}",
                            m.range().start,
                            m.range().len(),
                            pattern.identifier(),
                            hex,
                        ));
                    }
                }
            }

            println!("{}", line);
        }
    }

    Ok(())
}
