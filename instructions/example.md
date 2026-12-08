This FlowPlan workspace keeps a per-project work log and shared notes in the space "Work". Before working on a project, read its notes; after finishing work, add one entry to the work log. Never store secrets.

Databases: Projects <projects-database-id>, Work Log <work-log-database-id>, Notes <notes-database-id>.

Find the project with query_database on Projects. Read notes with query_database on Notes (query = the project name), then get_record for the relevant ones. Log work with create_record on Work Log: Name (the outcome), Project, Date, Status, and a document with Summary, Changes, Decisions and Follow-ups.
