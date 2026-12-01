export function SkeletonRows({ cols = 5, rows = 6 }) {
  return (
    <div className="tablewrap" aria-busy="true" aria-label="Loading">
      <table>
        <thead><tr>{Array.from({ length: cols }, (_, i) => <th key={i}><span className="skel" style={{ width: 60 }} /></th>)}</tr></thead>
        <tbody>
          {Array.from({ length: rows }, (_, r) => (
            <tr key={r}>{Array.from({ length: cols }, (_, c) => (
              <td key={c}><span className="skel" style={{ width: `${45 + ((r * 7 + c * 13) % 45)}%` }} /></td>
            ))}</tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function SkeletonPage() {
  return (
    <div aria-busy="true" aria-label="Loading">
      <span className="skel" style={{ width: 220, height: 28, marginBottom: 18 }} />
      <div className="skel-grid">
        {[0, 1, 2, 3].map(i => <div key={i} className="skel skel-card" />)}
      </div>
      <div className="skel skel-block" />
    </div>
  )
}
