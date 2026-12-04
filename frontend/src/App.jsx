
import { useState } from 'react'
import './App.css'

const API_BASE =
  import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000'

function App() {
  const [message, setMessage] = useState('')
  const [url, setUrl] = useState('')
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [selectedFile, setSelectedFile] = useState(null)
  const [fileResult, setFileResult] = useState(null)
  const [fileError, setFileError] = useState('')
  const [fileLoading, setFileLoading] = useState(false)

  async function analyze() {
    if (!message.trim() && !url.trim()) {
      setError('Enter a message, URL, or both to analyze.')
      return
    }

    if (message.trim() && message.trim().length < 5) {
      setError('Message must contain at least 5 characters.')
      return
    }

    if (url.trim() && url.trim().length < 3) {
      setError('Please enter a valid URL.')
      return
    }

    setLoading(true)
    setError('')
    setResult(null)

    try {
      const response = await fetch(`${API_BASE}/api/v1/analyze/combined`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          text: message.trim(),
          url: url.trim(),
        }),
      })

      const data = await response.json()

      if (!response.ok) {
        throw new Error(data.detail || 'Analysis request failed.')
      }

      setResult(data)
    } catch (err) {
      setError(
        err.message === 'Failed to fetch'
          ? 'Cannot connect to ScamShield API. Check that your backend is running.'
          : err.message,
      )
    } finally {
      setLoading(false)
    }
  }

async function analyzeFile() {
  if (!selectedFile) {
    setFileError('Please select a file first.')
    return
  }

  if (selectedFile.size > 10 * 1024 * 1024) {
    setFileError('File size must not exceed 10 MB.')
    return
  }

  setFileLoading(true)
  setFileError('')
  setFileResult(null)

  try {
    const formData = new FormData()
    formData.append('file', selectedFile)

    const response = await fetch(`${API_BASE}/api/v1/files/analyze`, {
      method: 'POST',
      body: formData,
    })

    const data = await response.json()

    if (!response.ok) {
      throw new Error(data.detail || 'File analysis failed.')
    }

    setFileResult(data)
  } catch (err) {
    setFileError(
      err.message === 'Failed to fetch'
        ? 'Cannot connect to the backend. Check that it is running.'
        : err.message,
    )
  } finally {
    setFileLoading(false)
  }
}
  function reset() {
    setMessage('')
    setUrl('')
    setResult(null)
    setError('')
  }

  const level = result?.risk_level || 'unknown'

  return (
    <div className="app-shell">
      <header className="topbar">
        <a className="brand" href="/">
          <span className="brand-icon">S</span>
          <span>
            <strong>ScamShield</strong>
            <small>INDIA</small>
          </span>
        </a>

        <div className="header-status">
          <span className="status-dot" />
          AI-assisted threat analysis
        </div>

        <span className="version">BETA · 0.1</span>
      </header>

      <main>
        <section className="hero">
          <div className="eyebrow">
            <span>✳</span> DIGITAL SAFETY, MADE SMARTER
          </div>

          <h1>
            Pause before you trust.
            <br />
            <span>Check before you click.</span>
          </h1>

          <p>
            Analyze suspicious messages and links for potential scam
            indicators. Make informed decisions before taking action.
          </p>
        </section>

        <section className="workspace">
          <div className="panel input-panel">
            <div className="panel-heading">
              <div>
                <span className="section-kicker">ANALYSIS WORKSPACE</span>
                <h2>Check a message or link</h2>
              </div>
              <span className="shield-symbol">◇</span>
            </div>

            <label htmlFor="message">Suspicious message</label>
            <textarea
              id="message"
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              placeholder="Paste an SMS, WhatsApp message, job offer, payment request, or suspicious email text..."
              maxLength={10000}
            />
            <div className="field-meta">
              <span>Personal details? Remove them before submitting.</span>
              <span>{message.length}/10000</span>
            </div>

            <div className="field-divider">
              <span>OPTIONAL</span>
            </div>

            <label htmlFor="url">Website or suspicious URL</label>
            <input
              id="url"
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com"
              maxLength={2048}
            />

            <div className="privacy-note">
              <span>▣</span>
              <p>
                Submit only content you are comfortable sharing with this
                analysis service. Avoid passwords, OTPs, and sensitive
                personal information.
              </p>
            </div>

            {error && <div className="error-message">{error}</div>}

            <button
              className="analyze-button"
              onClick={analyze}
              disabled={loading}
            >
              {loading ? 'Analyzing indicators...' : 'Analyze for scam indicators'}
              {!loading && <span>↗</span>}
            </button>

            <button className="reset-button" onClick={reset}>
              Clear workspace
            </button>
          </div>

          <div className="panel result-panel">
            <div className="panel-heading">
              <div>
                <span className="section-kicker">INTELLIGENCE REPORT</span>
                <h2>Analysis results</h2>
              </div>
              <span className="report-icon">⌁</span>
            </div>

            {!result && !loading && (
              <div className="empty-state">
                <div className="empty-orbit">
                  <span>⌕</span>
                </div>
                <h3>Your results will appear here</h3>
                <p>
                  Submit a message or URL to see detected indicators,
                  an assessment score, and contextual explanations.
                </p>
                <div className="empty-tags">
                  <span>Message analysis</span>
                  <span>URL signals</span>
                  <span>Risk assessment</span>
                </div>
              </div>
            )}

            {loading && (
              <div className="loading-state">
                <div className="loader" />
                <h3>Inspecting submitted content</h3>
                <p>Evaluating available indicators...</p>
              </div>
            )}

            {result && (
              <div className="results">
                <div className={`risk-summary ${level}`}>
                  <span className="risk-label">INDICATOR ASSESSMENT</span>
                  <div className="risk-main">
                    <strong>{result.risk_score}<small>/100</small></strong>
                    <span className={`risk-badge ${level}`}>
                      {level.toUpperCase()}
                    </span>
                  </div>
                  <div className="score-track">
                    <span style={{ width: `${result.risk_score}%` }} />
                  </div>
                  <p>
                    This score reflects indicators detected by the current
                    heuristic engine. It is not a probability of fraud.
                  </p>
                </div>

                <div className="findings-heading">
                  <h3>Detected indicators</h3>
                </div>

                {result.text_analysis && (
                  <div className="analysis-section">
                    <h4>Message analysis</h4>
                    {result.text_analysis.findings.length ? (
                      result.text_analysis.findings.map((item, index) => (
                        <div className="finding" key={`text-${index}`}>
                          <span className="finding-mark">!</span>
                          <div>
                            <strong>{item.explanation || item.category}</strong>
                            <p>{item.category.replaceAll('_', ' ')}</p>
                          </div>
                        </div>
                      ))
                    ) : (
                      <p className="no-findings">
                        No configured message indicators detected.
                      </p>
                    )}
                  </div>
                )}

                {result.url_analysis && (
                  <div className="analysis-section">
                    <h4>URL analysis</h4>
                    {result.url_analysis.valid ? (
                      <>
                        <div className="hostname">
                          {result.url_analysis.hostname}
                        </div>
                        {result.url_analysis.findings.length ? (
                          result.url_analysis.findings.map((item, index) => (
                            <div className="finding" key={`url-${index}`}>
                              <span className="finding-mark">!</span>
                              <div>
                                <strong>{item}</strong>
                                <p>URL indicator</p>
                              </div>
                            </div>
                          ))
                        ) : (
                          <p className="no-findings">
                            No configured URL indicators detected.
                          </p>
                        )}
                      </>
                    ) : (
                      <p className="no-findings">
                        URL structure could not be validated.
                      </p>
                    )}
                  </div>
                )}

                <div className="report-disclaimer">
                  <strong>Important</strong>
                  <p>{result.disclaimer}</p>
                  <p>
                    A low score does not guarantee safety. Verify through
                    official channels before sharing information or money.
                  </p>
                </div>
              </div>
            )}
          </div>
        </section>

<section className="file-workspace panel">
  <div className="panel-heading">
    <div>
      <span className="section-kicker">FILE INTELLIGENCE</span>
      <h2>Analyze a suspicious file</h2>
    </div>
    <span className="shield-symbol">◇</span>
  </div>

  <p className="file-description">
    Inspect supported files for format information, extension mismatches,
    and SHA-256 fingerprints. This is not a malware scan.
  </p>

  <label htmlFor="file-upload">Choose a file (maximum 10 MB)</label>

  <input
    id="file-upload"
    type="file"
    accept=".pdf,.jpg,.jpeg,.png,.gif,.doc,.xls,.ppt,.docx,.xlsx,.pptx,.apk,.jar,.zip,.exe,.rar,.7z"
    onChange={(e) => {
      setSelectedFile(e.target.files?.[0] || null)
      setFileResult(null)
      setFileError('')
    }}
  />

  {selectedFile && (
    <p className="file-description">
      Selected: {selectedFile.name} ({(selectedFile.size / 1024).toFixed(1)} KB)
    </p>
  )}

  {fileError && <div className="error-message">{fileError}</div>}

  <button
    className="analyze-button"
    onClick={analyzeFile}
    disabled={fileLoading}
  >
    {fileLoading ? 'Inspecting file...' : 'Analyze file'}
  </button>

  {fileResult && (
    <div className="file-results">
      <h3>File inspection results</h3>
      <p><strong>Filename:</strong> {fileResult.filename}</p>
      <p><strong>Detected type:</strong> {fileResult.detected_type}</p>
      <p><strong>Size:</strong> {fileResult.size_bytes} bytes</p>
      <p>
        <strong>Extension match:</strong>{' '}
        {fileResult.extension_matches === null
          ? 'Unknown'
          : fileResult.extension_matches
            ? 'Yes'
            : 'No — possible mismatch'}
      </p>
      <p><strong>SHA-256:</strong></p>
      <code className="file-hash">{fileResult.sha256}</code>
      <p className="file-description">{fileResult.status}</p>

      {fileResult.pdf_analysis && (
        <div className="pdf-analysis">
          <h3>PDF Security Inspection</h3>

          <p>
            <strong>Analysis status:</strong>{' '}
            {fileResult.pdf_analysis.analysis_status}
          </p>
          <p>
            <strong>Pages:</strong>{' '}
            {fileResult.pdf_analysis.page_count ?? 'Unavailable'}
          </p>
          <p>
            <strong>Encrypted:</strong>{' '}
            {fileResult.pdf_analysis.encrypted ? 'Yes' : 'No'}
          </p>
          <p>
            <strong>JavaScript detected:</strong>{' '}
            {fileResult.pdf_analysis.javascript_detected ? 'Yes' : 'No'}
          </p>
          <p>
            <strong>Embedded files detected:</strong>{' '}
            {fileResult.pdf_analysis.embedded_files_detected ? 'Yes' : 'No'}
          </p>

          <h4>External links</h4>
          {fileResult.pdf_analysis.external_links.length > 0 ? (
            <ul>
              {fileResult.pdf_analysis.external_links.map((link, index) => (
                <li key={index}>{link}</li>
              ))}
            </ul>
          ) : (
            <p>None detected.</p>
          )}

          <h4>Document metadata</h4>
          {Object.keys(fileResult.pdf_analysis.metadata).length > 0 ? (
            <ul>
              {Object.entries(fileResult.pdf_analysis.metadata).map(
                ([key, value]) => (
                  <li key={key}>
                    <strong>{key}:</strong> {value}
                  </li>
                ),
              )}
            </ul>
          ) : (
            <p>No metadata found.</p>
          )}

          <h4>Inspection indicators</h4>
          {fileResult.pdf_analysis.indicators.length > 0 ? (
            <ul>
              {fileResult.pdf_analysis.indicators.map((indicator, index) => (
                <li key={index}>{indicator.replaceAll('_', ' ')}</li>
              ))}
            </ul>
          ) : (
            <p>No inspection indicators detected.</p>
          )}

          <p className="file-description">
            These are inspection indicators, not proof that a PDF is malicious.
          </p>
        </div>
      )}
    </div>
  )}
</section>
        <section className="feature-strip">
          <div>
            <span className="feature-icon">⌘</span>
            <div>
              <strong>Explainable indicators</strong>
              <p>Understand what triggered an assessment.</p>
            </div>
          </div>
          <div>
            <span className="feature-icon">◎</span>
            <div>
              <strong>URL signal inspection</strong>
              <p>Check structural warning signs in links.</p>
            </div>
          </div>
          <div>
            <span className="feature-icon">◈</span>
            <div>
              <strong>Awareness first</strong>
              <p>Support safer decisions, not automated verdicts.</p>
            </div>
          </div>
        </section>
      </main>

      <footer>
        <span>SCAMSHIELD INDIA</span>
        <p>Built for awareness. Designed for safer digital decisions.</p>
        <span className="footer-status">HEURISTIC ENGINE · MVP</span>
      </footer>
    </div>
  )
}

export default App
