/** The package ships these types where its own `exports` hide them. */
declare module 'fake-indexeddb/lib/FDBCursor' {
  const FDBCursor: typeof IDBCursor
  export default FDBCursor
}
