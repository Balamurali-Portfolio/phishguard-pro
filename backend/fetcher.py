"""
Gmail Email Fetcher — Enhanced with Raw Header Extraction
Fetches emails from Gmail API including authentication headers for the header analyzer.
"""

from googleapiclient.discovery import build
from googleapiclient.errors import HttpError
import base64


# Headers we want to extract for analysis
ANALYSIS_HEADERS = [
    'From', 'Reply-To', 'Subject', 'Date', 'To',
    'Authentication-Results', 'Received-SPF', 'DKIM-Signature',
    'ARC-Authentication-Results', 'Return-Path', 'X-Mailer',
]


def get_user_profile(creds):
    """
    Returns the authenticated user's display name, email, and initials.
    Uses the Gmail profile endpoint (no extra scopes needed).
    """
    try:
        service = build('gmail', 'v1', credentials=creds)
        profile = service.users().getProfile(userId='me').execute()
        email = profile.get('emailAddress', '')
        name = email.split('@')[0].replace('.', ' ').title()
        initials = ''.join(p[0].upper() for p in name.split()[:2])
        return {'name': name, 'email': email, 'initials': initials}
    except Exception as e:
        print(f'[Fetcher] Could not fetch user profile: {e}')
        return {'name': 'User', 'email': '', 'initials': 'U'}


def fetch_emails(creds, max_results=10):
    """
    Fetches emails using the provided credentials.
    Returns a list of email dicts with subject, body, sender, and raw headers.
    """
    try:
        service = build('gmail', 'v1', credentials=creds)
        
        # Get list of messages in INBOX
        results = service.users().messages().list(
            userId='me', labelIds=['INBOX'], maxResults=max_results
        ).execute()
        messages = results.get('messages', [])

        if not messages:
            print('No messages found.')
            return []

        print(f'Fetching details for {len(messages)} messages...')
        email_data = []

        for count, message in enumerate(messages, 1):
            try:
                msg = service.users().messages().get(
                    userId='me', id=message['id'], format='full'
                ).execute()
                
                payload = msg.get('payload', {})
                headers = payload.get('headers', [])
                
                subject = 'No Subject'
                sender = 'Unknown Sender'
                raw_headers = {}
                
                for header in headers:
                    name = header['name']
                    value = header['value']
                    
                    if name == 'Subject':
                        subject = value
                    elif name == 'From':
                        sender = value
                    
                    # Capture all analysis-relevant headers
                    if name in ANALYSIS_HEADERS:
                        raw_headers[name] = value

                # Extract date header
                date_str = raw_headers.get('Date', '')

                # Extract body (handling multipart and non-multipart)
                body = ''
                html_body = ''
                
                if 'parts' in payload:
                    for part in payload['parts']:
                        mime_type = part.get('mimeType', '')
                        data = part.get('body', {}).get('data')
                        
                        if mime_type == 'text/plain' and data:
                            body = base64.urlsafe_b64decode(data).decode('utf-8', errors='ignore')
                        elif mime_type == 'text/html' and data:
                            html_body = base64.urlsafe_b64decode(data).decode('utf-8', errors='ignore')
                        
                        # Handle nested multipart
                        if 'parts' in part:
                            for sub_part in part['parts']:
                                sub_mime = sub_part.get('mimeType', '')
                                sub_data = sub_part.get('body', {}).get('data')
                                if sub_mime == 'text/plain' and sub_data and not body:
                                    body = base64.urlsafe_b64decode(sub_data).decode('utf-8', errors='ignore')
                                elif sub_mime == 'text/html' and sub_data and not html_body:
                                    html_body = base64.urlsafe_b64decode(sub_data).decode('utf-8', errors='ignore')
                else:
                    data = payload.get('body', {}).get('data')
                    if data:
                        body = base64.urlsafe_b64decode(data).decode('utf-8', errors='ignore')

                # Use HTML body as fallback (for URL extraction), but prefer plain text for content analysis
                full_body = body if body else html_body

                email_data.append({
                    'id': message['id'],
                    'sender': sender,
                    'subject': subject,
                    'body': full_body,
                    'html_body': html_body,
                    'date': date_str,
                    'raw_headers': raw_headers,
                })
                # Safely print subject avoiding unicode encode errors on Windows
                safe_subj = subject[:50].encode('ascii', 'replace').decode('ascii')
                print(f"[{count}/{len(messages)}] Fetched: {safe_subj}...")
            except Exception as e:
                print(f"Error parsing email {message['id']}: {e}")
                continue
            
        return email_data
        
    except HttpError as error:
        print(f'An error occurred: {error}')
        return []
    except Exception as error:
        print(f'Unexpected error in fetch_emails: {error}')
        import traceback
        traceback.print_exc()
        return []
