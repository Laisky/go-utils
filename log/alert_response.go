package log

import "github.com/Laisky/graphql"

// maxAlertResponseBytes bounds the bytes consumed by GraphQL from the final
// HTTP response, after any decompression by the caller's transport.
const maxAlertResponseBytes = 1 << 20

// graphqlClient returns a GraphQL client using the original caller-owned HTTP
// client. The GraphQL consumer, not net/http, enforces the response budget.
func (a *Alert) graphqlClient() *graphql.Client {
	return graphql.NewClient(a.pushAPI, a.client, graphql.WithMaxResponseBytes(maxAlertResponseBytes))
}
