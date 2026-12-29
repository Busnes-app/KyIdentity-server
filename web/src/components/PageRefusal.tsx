/** Shown in place of an administration page that this server doesn't have, or that isn't for this person. */
export function PageRefusal({ reason }: { reason: 'hidden' | 'denied' }) {
  return (
    <div className="admin-page">
      <div className="page-header"><h1 className="page-title">{reason === 'hidden' ? 'Page not available' : 'No access to this page'}</h1></div>
      <div className="alert-box" role="alert">
        <p>{reason === 'hidden'
          ? 'This server doesn’t have this page.'
          : 'Your account doesn’t have the rights for this page. Ask an administrator if you need it.'}</p>
      </div>
    </div>
  );
}
