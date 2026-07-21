load('runzero.types', 'ImportAsset', 'NetworkInterface')
load('json', json_encode='encode', json_decode='decode')
load('net', 'ip_address')
load('http', http_post='post', http_get='get', 'url_encode')

SOPHOS_AUTH_URL = 'https://id.sophos.com/api/v2/oauth2/token'
SOPHOS_WHOAMI_URL = 'https://api.central.sophos.com/whoami/v1'
SOPHOS_PAGE_SIZE = 500


# --- Authentification OAuth2 ---

def get_token(client_id, client_secret):
    headers = {'Content-Type': 'application/x-www-form-urlencoded'}
    payload = {
        'grant_type': 'client_credentials',
        'client_id': client_id,
        'client_secret': client_secret,
        'scope': 'token',
    }
    resp = http_post(SOPHOS_AUTH_URL, headers=headers, body=bytes(url_encode(payload)))
    if resp.status_code != 200:
        print('Sophos auth failed: {}'.format(resp.status_code))
        return None
    data = json_decode(resp.body)
    if not data:
        print('Sophos auth: invalid response body')
        return None
    return data.get('access_token')


# --- Whoami : récupère tenant_id + data_region URL ---

def get_whoami(token):
    headers = {
        'Authorization': 'Bearer {}'.format(token),
        'Content-Type': 'application/json',
    }
    resp = http_get(SOPHOS_WHOAMI_URL, headers=headers)
    if resp.status_code != 200:
        print('Sophos whoami failed: {}'.format(resp.status_code))
        return None, None
    data = json_decode(resp.body)
    if not data:
        print('Sophos whoami: invalid response body')
        return None, None
    tenant_id = data.get('id', '')
    data_region = data.get('apiHosts', {}).get('dataRegion', '')
    if not tenant_id or not data_region:
        print('Sophos whoami: missing tenant_id or dataRegion')
        return None, None
    return tenant_id, data_region


# --- Récupération paginée des endpoints ---

def get_endpoints(token, tenant_id, data_region):
    url = '{}/endpoint/v1/endpoints'.format(data_region)
    headers = {
        'Authorization': 'Bearer {}'.format(token),
        'X-Tenant-ID': tenant_id,
        'Content-Type': 'application/json',
    }
    all_endpoints = []
    next_key = ''

    for _ in range(200):  # max 200 pages = 100 000 endpoints
        params = {'pageSize': SOPHOS_PAGE_SIZE}
        if next_key:
            params['pageFromKey'] = next_key

        resp = http_get(url, headers=headers, params=params)
        if resp.status_code != 200:
            print('Sophos endpoints fetch failed: {}'.format(resp.status_code))
            return None

        data = json_decode(resp.body)
        if not data:
            print('Sophos endpoints: invalid response body')
            return None

        items = data.get('items', [])
        all_endpoints.extend(items)

        pages = data.get('pages', {})
        next_key = pages.get('nextKey', '')
        if not next_key:
            break

    return all_endpoints


# --- Construction des NetworkInterfaces runZero ---

def build_network_interface(ips, mac):
    ip4s = []
    ip6s = []
    for ip in ips[:99]:
        if not ip:
            continue
        ip_addr = ip_address(ip)
        if ip_addr.version == 4:
            ip4s.append(ip_addr)
        elif ip_addr.version == 6:
            ip6s.append(ip_addr)

    if mac:
        return NetworkInterface(macAddress=mac, ipv4Addresses=ip4s, ipv6Addresses=ip6s)
    return NetworkInterface(ipv4Addresses=ip4s, ipv6Addresses=ip6s)


# --- Mapping endpoint Sophos -> ImportAsset runZero ---

def build_assets(endpoints):
    imported_assets = []

    for item in endpoints:
        endpoint_id = item.get('id', '')
        if not endpoint_id:
            continue

        hostname = item.get('hostname', '')

        # OS
        os_obj = item.get('os', {})
        os_name = os_obj.get('name', '').strip()
        major = os_obj.get('majorVersion', None)
        minor = os_obj.get('minorVersion', None)
        os_version = ''
        if major != None:
            os_version = str(major)
            if minor != None:
                os_version = '{}.{}'.format(major, minor)

        # Type d'asset : 'computer' -> 'desktop', 'server' -> 'server'
        endpoint_type = item.get('type', '')
        asset_type = 'server'
        if endpoint_type == 'computer':
            asset_type = 'desktop'

        # Réseau : IPv4 + IPv6, sans fallback 0.0.0.0
        ips = item.get('ipv4Addresses', []) + item.get('ipv6Addresses', [])

        # MAC : champ pluriel macAddresses, on prend le premier
        macs = item.get('macAddresses', [])
        mac = macs[0] if macs else ''

        network = build_network_interface(ips=ips, mac=mac)

        # Santé Sophos
        health = item.get('health', {})
        health_overall = health.get('overall', '')
        threats_status = health.get('threats', {}).get('status', '')
        services_status = health.get('services', {}).get('status', '')

        custom_attrs = {
            'sophos.id': endpoint_id,
            'sophos.hostname': hostname,
            'sophos.type': endpoint_type,
            'sophos.assetType': asset_type,
            'sophos.os.name': os_name,
            'sophos.os.platform': os_obj.get('platform', ''),
            'sophos.os.majorVersion': str(os_obj.get('majorVersion', '')),
            'sophos.os.minorVersion': str(os_obj.get('minorVersion', '')),
            'sophos.health.overall': health_overall,
            'sophos.health.threats': threats_status,
            'sophos.health.services': services_status,
            'sophos.tamperProtection': str(item.get('tamperProtectionEnabled', '')),
            'sophos.group.name': item.get('group', {}).get('name', ''),
            'sophos.lastSeenAt': item.get('lastSeenAt', ''),
            'sophos.assignedProducts': str(item.get('assignedProducts', [])),
        }

        imported_assets.append(
            ImportAsset(
                id=endpoint_id,
                hostnames=[hostname] if hostname else [],
                networkInterfaces=[network],
                os=os_name,
                osVersion=os_version,
                customAttributes=custom_attrs,
            )
        )

    return imported_assets


# --- Point d'entrée principal ---

def main(*args, **kwargs):
    client_id = kwargs.get('access_key', '')
    client_secret = kwargs.get('access_secret', '')

    if not client_id or not client_secret:
        print('Missing credentials: access_key and access_secret are required')
        return None

    # 1. Auth
    token = get_token(client_id, client_secret)
    if not token:
        print('Failed to obtain Sophos token')
        return None

    # 2. Whoami -> tenant_id + data_region
    tenant_id, data_region = get_whoami(token)
    if not tenant_id or not data_region:
        print('Failed to resolve Sophos tenant/region')
        return None

    print('Tenant ID: {}'.format(tenant_id))
    print('Data region: {}'.format(data_region))

    # 3. Fetch endpoints
    endpoints = get_endpoints(token, tenant_id, data_region)
    if not endpoints:
        print('No endpoints returned from Sophos Central')
        return None

    print('Endpoints retrieved: {}'.format(len(endpoints)))

    # 4. Build ImportAssets
    assets = build_assets(endpoints)
    print('Assets built: {}'.format(len(assets)))

    return assets
