// Package accessdb keeps the accounts of access in an SQLite file of
// github.com/cplieger/go/sqlitestore, beside an app's own tables.
//
// [Part] is the tables of access for sqlitestore.File.Parts. [New] makes the
// account.Store over the open file. [In] and [SQL] let one save write accounts
// and the app's own rows together.
//
// Every table begins with access_. An app reads them as it likes and writes
// them only through account.
package accessdb
