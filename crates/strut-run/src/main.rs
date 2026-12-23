//! The runner with no package: it can remember, report and alert, and do
//! nothing to its server. For the tests, and to build a package's from.

fn main() -> anyhow::Result<()> {
    strut_run::main(&[])
}
