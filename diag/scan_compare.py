"""Diagnostik: bandingkan keputusan imbasan V4 (lama) dan V5 (baru) untuk laman sah."""
import importlib, os, sys, json, time, traceback, warnings
warnings.filterwarnings('ignore')
URLS = ['https://www.ppj.gov.my', 'ppj.gov.my', 'https://www.ukm.edu.my', 'ukm.edu.my',
        'https://www.utm.my', 'https://www.wikipedia.org', 'https://www.google.com']
NAMES = ['UsingIP','LongURL','ShortURL','Symbol@','Redirecting//','PrefixSuffix-','SubDomains','HTTPS',
         'DomainRegLen','Favicon','NonStdPort','HTTPSDomainURL','RequestURL','AnchorURL','LinksInScriptTags',
         'ServerFormHandler','InfoEmail','AbnormalURL','WebsiteForwarding','StatusBarCust','DisableRightClick',
         'UsingPopupWindow','IframeRedirection','AgeofDomain','DNSRecording','WebsiteTraffic','PageRank',
         'GoogleIndex','LinksPointingToPage','StatsReport']

def run(folder):
    root = os.path.abspath(folder)
    for m in ['feature', 'scanner', 'database']:
        sys.modules.pop(m, None)
    sys.path.insert(0, root)
    os.chdir(root)
    try:
        import database; database.create_db()
        import feature, scanner
        out = {}
        for u in URLS:
            t = time.time()
            try:
                res = scanner.scan_url_detailed(u)
                fe = feature.FeatureExtraction(scanner.normalize_url(u))
                feats = fe.getFeaturesList()
                info = {
                    'result': [res[0], res[1], res[2], res[3]],
                    'secs': round(time.time() - t, 1),
                    'reachable': fe.is_reachable() if hasattr(fe, 'is_reachable') else None,
                    'status': getattr(getattr(fe, 'response', None), 'status_code', None),
                    'final_url': getattr(getattr(fe, 'response', None), 'url', None),
                    'html_len': len(getattr(getattr(fe, 'response', None), 'text', '') or ''),
                    'redirects': len(getattr(getattr(fe, 'response', None), 'history', []) or []),
                    'whois_available': getattr(fe, 'whois_available', None),
                    'creation_date': str(getattr(fe, 'creation_date', None)),
                    'tranco_rank': getattr(fe, 'tranco_rank', None),
                    'ssl_invalid': getattr(fe, 'ssl_invalid', None),
                    'neg_features': {NAMES[i]: v for i, v in enumerate(feats) if v == -1},
                }
            except Exception:
                info = {'error': traceback.format_exc()[-800:]}
            out[u] = info
        return out
    finally:
        sys.path.remove(root)

if __name__ == '__main__':
    folder = sys.argv[1]
    print(f'===== {folder} =====')
    print(json.dumps(run(folder), indent=1, default=str))
