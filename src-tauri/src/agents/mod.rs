// @agent-context: agent discovery. registry = where each agent keeps its artifacts;
// scanner = glob those paths, read raw bytes, parse, and stamp a security verdict;
// provenance = derive where an artifact came from (repo, marketplace, author).
pub mod provenance;
pub mod registry;
pub mod scanner;
