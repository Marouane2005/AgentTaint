# agent-os-graphql-inspect

Lists what a GraphQL request does: the fields it selects and the arguments they get, with variables, defaults, fragments and batches filled in. The gateway checks these arguments one by one, and policies can name fields such as `mutation.deleteTeam`.

The crate reports and never decides. If two servers could read a request differently, or it cannot be followed to the end, it is refused: members or arguments given twice, a query both in the address and in the body, missing or circular fragments, more than 2,000 fields.

Every operation of a document counts, whatever `operationName` says.

**Known limits.** An address counts as a GraphQL endpoint if its path has a part named `graphql` or `gql`. Elsewhere a request is read as GraphQL only if it parses as such. Persisted queries and file uploads carry no readable query; they are checked like any other request.

- **Contract version:** none. It takes text and returns plain values.
- **Depends on:** no other workspace crate.
- **Test:** `cargo test -p agent-os-graphql-inspect`
