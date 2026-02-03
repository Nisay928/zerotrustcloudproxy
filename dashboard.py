"""
User Dashboard Blueprint
Provides user-specific endpoints and dashboard for non-admin users
"""
from flask import Blueprint, render_template, jsonify, request
from auth.authentication import token_required, log_activity
from database.models import User, FileResource, AllowedResource
from functools import wraps
import jwt
from config import config

# Create Blueprint
user_bp = Blueprint('user', __name__, url_prefix='/user')


def user_required(f):
    """
    Decorator to ensure only users with 'user' role can access the route
    Must be used after @token_required decorator
    """
    @wraps(f)
    def decorated(current_user, *args, **kwargs):
        # Check if user has 'user' role
        if current_user.role != 'user':
            return jsonify({'error': 'Access forbidden - User role required'}), 403
        
        return f(current_user, *args, **kwargs)
    
    return decorated


@user_bp.route('/dashboard')
def dashboard():
    """
    User Dashboard - Main page for non-admin users
    Protected by JWT token validation (handled in frontend)
    """
    return render_template('user_dashboard.html')


@user_bp.route('/files')
def files_page():
    """
    User Files Browser Page - Beautiful file browser for accessing department files
    Protected by JWT token validation (handled in frontend)
    """
    return render_template('user_files.html')


@user_bp.route('/proxy-access')
def proxy_access_page():
    """
    User Proxy Access Page - Access external URLs through Zero Trust proxy
    Protected by JWT token validation (handled in frontend)
    """
    return render_template('user_proxy_access.html')


@user_bp.route('/profile', methods=['GET'])
@token_required
@user_required
def get_profile(current_user):
    """
    Get current user profile information
    """
    return jsonify({
        'username': current_user.username,
        'email': current_user.email,
        'role': current_user.role,
        'mfa_enabled': current_user.mfa_enabled,
        'created_at': current_user.created_at.isoformat() if current_user.created_at else None
    }), 200


@user_bp.route('/access-resource', methods=['POST'])
@token_required
@user_required
def access_resource(current_user):
    """
    Simulate accessing a resource via secure proxy
    This is a demo endpoint showing how users can access resources
    """
    data = request.get_json()
    resource_url = data.get('resource_url', 'https://api.example.com/data')
    
    # Log the access attempt
    log_activity(current_user.id, 'resource_access', f'Accessed resource: {resource_url}', True)
    
    return jsonify({
        'success': True,
        'message': 'Resource accessed successfully via Zero Trust Proxy',
        'resource': resource_url,
        'user': current_user.username,
        'secured': True,
        'timestamp': 'Just now'
    }), 200


@user_bp.route('/mfa/enroll', methods=['POST'])
@token_required
@user_required
def enroll_mfa(current_user):
    """
    Enroll user in MFA - generates secret and enables MFA
    """
    import pyotp
    from database.models import db
    
    if current_user.mfa_enabled:
        return jsonify({'error': 'MFA is already enabled'}), 400
    
    # Generate MFA secret
    secret = pyotp.random_base32()
    current_user.mfa_secret = secret
    current_user.mfa_enabled = True
    db.session.commit()
    
    # Log activity
    log_activity(current_user.id, 'mfa_enrollment', 'MFA enrolled successfully', True)
    
    return jsonify({
        'message': 'MFA enrolled successfully',
        'secret': secret,
        'qr_code_url': f'/user/mfa/qrcode'
    }), 200


@user_bp.route('/mfa/qrcode', methods=['GET'])
@token_required
@user_required
def get_qr_code(current_user):
    """
    Get QR code for MFA setup
    """
    print(f"[DEBUG] get_qr_code called for user: {current_user.username}")
    print(f"[DEBUG] User ID: {current_user.id}, MFA enabled: {current_user.mfa_enabled}")
    
    import pyotp
    import qrcode
    from io import BytesIO
    import base64
    from flask import make_response
    
    if not current_user.mfa_secret:
        return jsonify({'error': 'MFA not enrolled yet'}), 400
    
    # Generate OTP URI
    totp = pyotp.TOTP(current_user.mfa_secret)
    uri = totp.provisioning_uri(
        name=current_user.username,
        issuer_name='Zero Trust Cloud Proxy'
    )
    
    # Generate QR code
    qr = qrcode.QRCode(version=1, box_size=10, border=5)
    qr.add_data(uri)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="black", back_color="white")
    
    # Convert to base64
    buffer = BytesIO()
    img.save(buffer, format='PNG')
    buffer.seek(0)
    img_base64 = base64.b64encode(buffer.getvalue()).decode()
    
    return jsonify({
        'qr_code': f'data:image/png;base64,{img_base64}',
        'secret': current_user.mfa_secret
    }), 200


@user_bp.route('/mfa/disable', methods=['POST'])
@token_required
@user_required
def disable_mfa(current_user):
    """
    Disable MFA for user
    """
    from database.models import db
    
    if not current_user.mfa_enabled:
        return jsonify({'error': 'MFA is not enabled'}), 400
    
    current_user.mfa_enabled = False
    current_user.mfa_secret = None
    db.session.commit()
    
    # Log activity
    log_activity(current_user.id, 'mfa_disabled', 'MFA disabled', True)
    
    return jsonify({
        'message': 'MFA disabled successfully'
    }), 200


@user_bp.route('/proxy/request', methods=['POST'])
@token_required
@user_required
def make_proxy_request(current_user):
    """
    Make a secure proxy request - requires MFA enabled
    """
    try:
        # Check if user has MFA enabled
        if not current_user.mfa_enabled:
            log_activity(current_user.id, 'Proxy access denied - MFA not enabled', request.remote_addr, 'Failed')
            return jsonify({'error': 'MFA must be enabled to access secure resources'}), 403
        
        # Get target URL from request
        data = request.get_json()
        target_url = data.get('target_url')
        
        if not target_url:
            return jsonify({'error': 'Target URL is required'}), 400
        
        # Validate URL
        if not target_url.startswith(('http://', 'https://')):
            return jsonify({'error': 'Invalid URL format'}), 400
        
        # Log the proxy access attempt
        log_activity(current_user.id, f'Proxy request to {target_url}', request.remote_addr, 'Success')
        
        # Make the proxy request
        import requests
        response = requests.get(
            target_url,
            timeout=10,
            headers={'User-Agent': f'ZeroTrustProxy/1.0 (User: {current_user.username})'}
        )
        
        # Return the response
        return jsonify({
            'success': True,
            'status_code': response.status_code,
            'content': response.text[:5000],  # Limit content size
            'headers': dict(response.headers),
            'url': response.url
        })
        
    except Exception as e:
        log_activity(current_user.id, f'Proxy request failed: {str(e)}', request.remote_addr, 'Failed')
        return jsonify({'error': str(e)}), 500


@user_bp.route('/proxy/history', methods=['GET'])
@token_required
@user_required
def proxy_history(current_user):
    """
    Get user's proxy request history
    """
    try:
        from database.models import ActivityLog
        # Get proxy-related activity logs for this user
        logs = ActivityLog.query.filter(
            ActivityLog.user_id == current_user.id,
            ActivityLog.action.like('%Proxy%')
        ).order_by(ActivityLog.timestamp.desc()).limit(20).all()
        
        return jsonify({
            'history': [{
                'action': log.action,
                'timestamp': log.timestamp.isoformat(),
                'ip_address': log.ip_address,
                'status': log.status
            } for log in logs]
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@user_bp.route('/proxy/download', methods=['POST'])
@token_required
@user_required
def download_file_via_proxy(current_user):
    """
    Download a file through the Zero Trust proxy - requires MFA enabled
    """
    try:
        # Check if user has MFA enabled
        if not current_user.mfa_enabled:
            log_activity(current_user.id, 'File download denied - MFA not enabled', 'failure', f'IP: {request.remote_addr}')
            return jsonify({'error': 'MFA must be enabled to download files'}), 403
        
        # Get request data
        data = request.get_json()
        target_url = data.get('target_url')
        filename = data.get('filename', 'download')
        
        if not target_url:
            return jsonify({'error': 'Target URL is required'}), 400
        
        # Validate URL
        if not target_url.startswith(('http://', 'https://')):
            return jsonify({'error': 'Invalid URL format'}), 400
        
        # Log the download attempt
        log_activity(current_user.id, f'File download: {filename}', 'success', f'IP: {request.remote_addr}')
        
        # Make the proxy request to download the file
        import requests
        from flask import Response
        
        response = requests.get(
            target_url,
            timeout=30,
            headers={'User-Agent': f'ZeroTrustProxy/1.0 (User: {current_user.username})'},
            stream=True
        )
        
        # Return the file as a downloadable response
        return Response(
            response.content,
            mimetype=response.headers.get('Content-Type', 'application/octet-stream'),
            headers={
                'Content-Disposition': f'attachment; filename="{filename}"',
                'Content-Length': response.headers.get('Content-Length', len(response.content))
            }
        )
        
    except Exception as e:
        log_activity(current_user.id, f'File download failed: {str(e)}', 'failure', f'IP: {request.remote_addr}')
        return jsonify({'error': str(e)}), 500


@user_bp.route('/proxy/view', methods=['POST'])
@token_required
@user_required
def view_file_via_proxy(current_user):
    """
    View a file through the Zero Trust proxy - requires MFA enabled
    """
    try:
        # Check if user has MFA enabled
        if not current_user.mfa_enabled:
            log_activity(current_user.id, 'File view denied - MFA not enabled', 'failure', f'IP: {request.remote_addr}')
            return jsonify({'error': 'MFA must be enabled to view files'}), 403
        
        # Get request data
        data = request.get_json()
        target_url = data.get('target_url')
        filename = data.get('filename', 'file')
        
        if not target_url:
            return jsonify({'error': 'Target URL is required'}), 400
        
        # Validate URL
        if not target_url.startswith(('http://', 'https://')):
            return jsonify({'error': 'Invalid URL format'}), 400
        
        # Log the view attempt
        log_activity(current_user.id, f'File view: {filename}', 'success', f'IP: {request.remote_addr}')
        
        # Make the proxy request to view the file
        import requests
        import base64
        
        response = requests.get(
            target_url,
            timeout=30,
            headers={'User-Agent': f'ZeroTrustProxy/1.0 (User: {current_user.username})'}
        )
        
        # Get file extension
        ext = filename.split('.')[-1].lower() if '.' in filename else ''
        
        # Return content based on file type
        if ext in ['txt', 'json', 'csv', 'md']:
            # Text-based files - return as text
            return jsonify({
                'success': True,
                'filename': filename,
                'content': response.text,
                'size': len(response.content),
                'mimetype': response.headers.get('Content-Type', 'text/plain')
            })
        elif ext in ['jpg', 'jpeg', 'png', 'gif']:
            # Image files - return as base64
            content_base64 = base64.b64encode(response.content).decode('utf-8')
            return jsonify({
                'success': True,
                'filename': filename,
                'content_base64': content_base64,
                'size': len(response.content),
                'mimetype': response.headers.get('Content-Type', 'image/jpeg')
            })
        else:
            # Other files - cannot preview
            return jsonify({
                'success': True,
                'filename': filename,
                'content': 'File type cannot be previewed',
                'size': len(response.content),
                'mimetype': response.headers.get('Content-Type', 'application/octet-stream')
            })
        
    except Exception as e:
        log_activity(current_user.id, f'File view failed: {str(e)}', 'failure', f'IP: {request.remote_addr}')
        return jsonify({'error': str(e)}), 500


@user_bp.route('/files/available', methods=['GET'])
@token_required
@user_required
def get_available_files(current_user):
    """
    Get list of files accessible to the current user based on their department.
    Returns only files where user's department is in the allowed_departments list.
    """
    try:
        # Get all files
        all_files = FileResource.query.all()
        
        # Filter files accessible to user's department
        accessible_files = [
            {
                'id': f.id,
                'filename': f.filename,
                'original_filename': f.original_filename,
                'description': f.description,
                'file_size': f.file_size,
                'mime_type': f.mime_type,
                'allowed_departments': f.get_allowed_departments_list(),
                'download_count': f.download_count,
                'created_at': f.created_at.isoformat() if f.created_at else None,
                'proxy_url': f'/proxy/files/{f.id}'  # URL for downloading through proxy
            }
            for f in all_files
            if f.is_accessible_by_department(current_user.department)
        ]
        
        return jsonify({
            'files': accessible_files,
            'user_department': current_user.department
        }), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@user_bp.route('/allowed-resources', methods=['GET'])
@token_required
def get_user_allowed_resources(current_user):
    """
    Get all allowed resources accessible by the current user
    Returns only resources that match user's role and department
    """
    try:
        # Get all active resources
        all_resources = AllowedResource.query.filter_by(is_active=True).all()
        
        # Filter resources based on user's role and department
        accessible_resources = []
        for resource in all_resources:
            can_access, reason = resource.is_accessible_by(
                current_user.role, 
                current_user.department
            )
            
            if can_access:
                accessible_resources.append(resource.to_dict())
        
        return jsonify({
            'success': True,
            'resources': accessible_resources,
            'user_role': current_user.role,
            'user_department': current_user.department
        }), 200
        
    except Exception as e:
        return jsonify({
            'success': False,
            'error': f'Failed to fetch allowed resources: {str(e)}'
        }), 500