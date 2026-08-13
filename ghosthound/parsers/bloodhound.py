"""
BloodHound data parser.

Handles loading and parsing BloodHound ZIP and JSON exports.
Normalizes BloodHound data into internal models.
"""

import json
import zipfile
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Any
from ..models import User, Computer, Group, Domain, Relationship, RelationshipType


# BloodHound ACE RightName → internal relationship type
ACE_RIGHT_MAP = {
    "GenericAll": RelationshipType.GENERIC_ALL,
    "GenericWrite": RelationshipType.GENERIC_WRITE,
    "ForceChangePassword": RelationshipType.FORCE_CHANGE_PASSWORD,
    "AddMember": RelationshipType.ADD_MEMBER,
    "AllExtendedRights": RelationshipType.ALL_EXTENDED_RIGHTS,
}

# Well-known SIDs (suffix) → display label when not in object maps
WELL_KNOWN_SID_LABELS = {
    "S-1-5-32-544": "BUILTIN\\Administrators",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-32-546": "BUILTIN\\Guests",
    "S-1-5-32-548": "BUILTIN\\Account Operators",
    "S-1-5-32-549": "BUILTIN\\Server Operators",
    "S-1-5-32-550": "BUILTIN\\Print Operators",
    "S-1-5-32-551": "BUILTIN\\Backup Operators",
    "S-1-5-32-552": "BUILTIN\\Replicators",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-18": "SYSTEM",
    "S-1-1-0": "Everyone",
}


class BloodHoundParser:
    """Parser for BloodHound ZIP and JSON exports."""
    
    # BloodHound JSON file names
    USERS_FILE = "users.json"
    COMPUTERS_FILE = "computers.json"
    GROUPS_FILE = "groups.json"
    DOMAINS_FILE = "domains.json"
    
    def __init__(self):
        self.raw_data: Dict[str, List[Dict[str, Any]]] = {}
        self.domains: Dict[str, Domain] = {}
        self.user_id_map: Dict[str, User] = {}
        self.computer_id_map: Dict[str, Computer] = {}
        self.group_id_map: Dict[str, Group] = {}
        self.relationships: List[Relationship] = []
        self._object_name_map: Dict[str, str] = {}
    
    def load(self, path: str) -> Dict[str, Domain]:
        """
        Load BloodHound data from ZIP or JSON files.
        
        Args:
            path: Path to ZIP file or directory containing JSON files
            
        Returns:
            Dictionary mapping domain names to Domain objects
        """
        path_obj = Path(path)
        
        if path_obj.suffix.lower() == ".zip":
            self._load_from_zip(path)
        elif path_obj.is_dir():
            self._load_from_directory(path_obj)
        else:
            raise ValueError(f"Invalid path: {path}. Must be a ZIP file or directory.")
        
        self._parse_data()
        self._build_relationships()
        return self.domains
    
    def _load_from_zip(self, zip_path: str) -> None:
        """Extract and load JSON files from BloodHound ZIP."""
        with tempfile.TemporaryDirectory() as tmpdir:
            with zipfile.ZipFile(zip_path, 'r') as zf:
                zf.extractall(tmpdir)
            
            tmpdir_path = Path(tmpdir)
            self._load_from_directory(tmpdir_path)
    
    def _load_from_directory(self, directory: Path) -> None:
        """Load JSON files from directory."""
        for json_type in [self.USERS_FILE, self.COMPUTERS_FILE,
                          self.GROUPS_FILE, self.DOMAINS_FILE]:
            json_path = self._resolve_json_file(directory, json_type)
            if json_path:
                self._load_json_file(json_path, json_type)
            elif json_type != self.DOMAINS_FILE:
                raise FileNotFoundError(
                    f"Required file not found: {json_type} in {directory}"
                )

    def _resolve_json_file(self, directory: Path, json_type: str) -> Optional[Path]:
        """
        Pick the best BloodHound JSON export for a given type.

        Prefers timestamp-prefixed collector exports (e.g. 20220210132706_users.json)
        over generic stub files (users.json) so small test fixtures do not shadow
        real BloodHound data.
        """
        pattern = f"*{json_type}"
        candidates = list(directory.rglob(pattern))
        if not candidates:
            return None

        def rank(path: Path) -> tuple:
            name = path.name.lower()
            suffix = json_type.lower()
            has_timestamp = (
                name.endswith(suffix)
                and len(name) > len(suffix) + 1
                and name[:14].isdigit()
                and name[14] == "_"
            )
            stat = path.stat()
            return (has_timestamp, stat.st_size, stat.st_mtime)

        return max(candidates, key=rank)
    
    def _load_json_file(self, file_path: Path, file_type: str) -> None:
        """Load a single JSON file."""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            # Handle both direct array and wrapped format
            if isinstance(data, list):
                self.raw_data[file_type] = data
            elif isinstance(data, dict) and "data" in data:
                self.raw_data[file_type] = data["data"]
            else:
                self.raw_data[file_type] = []
                
        except json.JSONDecodeError as e:
            print(f"Warning: Failed to parse {file_path}: {e}")
            self.raw_data[file_type] = []
    
    def _parse_data(self) -> None:
        """Parse loaded JSON data into normalized models."""
        self._parse_domains()
        self._parse_users()
        self._parse_computers()
        self._parse_groups()
        self._build_object_name_map()
        self._resolve_memberships()
        self._link_objects_to_domains()
    
    def _parse_domains(self) -> None:
        """Parse domains from BloodHound data."""
        domains_data = self.raw_data.get(self.DOMAINS_FILE, [])
        
        for domain_data in domains_data:
            domain = self._parse_domain_object(domain_data)
            self.domains[domain.name] = domain
    
    def _parse_domain_object(self, data: Dict[str, Any]) -> Domain:
        """Parse a single domain object."""
        # BloodHound JSON uses PascalCase keys
        name = self._get_property(data, "Properties.name", "")
        object_id = self._get_property(data, "ObjectIdentifier", "")
        sid = self._get_property(data, "Properties.domainsid", "")
        
        return Domain(
            name=name,
            domain_sid=sid,
            object_id=object_id,
            properties=self._extract_properties(data)
        )
    
    def _parse_users(self) -> None:
        """Parse users from BloodHound data."""
        users_data = self.raw_data.get(self.USERS_FILE, [])
        
        for user_data in users_data:
            user = self._parse_user_object(user_data)
            self.user_id_map[user.object_id] = user
    
    def _parse_user_object(self, data: Dict[str, Any]) -> User:
        """Parse a single user object."""
        # BloodHound JSON uses PascalCase keys
        name = self._get_property(data, "Properties.name", "")
        object_id = self._get_property(data, "ObjectIdentifier", "")
        
        # Extract domain from name (format: USER@DOMAIN.COM or from Properties.domain)
        domain = self._get_property(data, "Properties.domain", "")
        if not domain and "@" in name:
            domain = name.split("@")[1]
        
        # Parse properties
        props = self._get_property(data, "Properties", {})
        enabled = self._get_property(props, "enabled", True)
        admin_count = self._get_property(props, "admincount", 0)
        # Handle both boolean and int values for admincount
        if isinstance(admin_count, bool):
            admin_count = 1 if admin_count else 0
        
        sensitive_to_delegation = not self._get_property(
            props, "sensitive", False
        )
        password_not_required = self._get_property(
            props, "passwordnotreqd", False
        )
        spns = self._get_property(props, "serviceprincipalnames", [])
        dont_require_preauth = self._get_property(props, "dontreqpreauth", False)
        password_never_expires = self._get_property(props, "pwdneverexpires", False)
        user_account_control = self._get_property(props, "useraccountcontrol", 0)
        has_unconstrained = self._has_unconstrained_delegation(user_account_control)
        if self._get_property(props, "unconstraineddelegation", False):
            has_unconstrained = True

        kerberoastable = len(spns) > 0 and enabled
        asrep_roastable = dont_require_preauth and enabled

        raw_groups = self._get_property(data, "GroupMembership", [])

        return User(
            name=name,
            domain=domain,
            object_id=object_id,
            enabled=enabled,
            kerberoastable=kerberoastable,
            asrep_roastable=asrep_roastable,
            dont_require_preauth=dont_require_preauth,
            admin_count=admin_count,
            sensitive_to_delegation=sensitive_to_delegation,
            password_not_required=password_not_required,
            password_never_expires=password_never_expires,
            has_spn=len(spns) > 0,
            has_unconstrained_delegation=has_unconstrained,
            service_principal_names=spns,
            member_of_groups=raw_groups,
            properties=self._extract_properties(data)
        )
    
    def _parse_computers(self) -> None:
        """Parse computers from BloodHound data."""
        computers_data = self.raw_data.get(self.COMPUTERS_FILE, [])
        
        for computer_data in computers_data:
            computer = self._parse_computer_object(computer_data)
            self.computer_id_map[computer.object_id] = computer
    
    def _parse_computer_object(self, data: Dict[str, Any]) -> Computer:
        """Parse a single computer object."""
        # BloodHound JSON uses PascalCase keys
        name = self._get_property(data, "Properties.name", "")
        object_id = self._get_property(data, "ObjectIdentifier", "")
        
        # Extract domain from Properties.domain field (preferred) or from name
        domain = self._get_property(data, "Properties.domain", "")
        if not domain:
            # Try extracting from name format: COMPUTER.DOMAIN or COMPUTER@DOMAIN
            if "@" in name:
                domain = name.split("@")[1]
            elif "." in name:
                # For FQDN format, take everything after first dot
                parts = name.split(".")
                if len(parts) > 1:
                    domain = ".".join(parts[1:])
        
        # Parse properties
        props = self._get_property(data, "Properties", {})
        enabled = self._get_property(props, "enabled", True)
        os = self._get_property(props, "operatingsystem", "")
        dns_hostname = self._get_property(props, "dnshostname", "")
        
        # Check for delegation
        user_account_control = self._get_property(
            props, "useraccountcontrol", 0
        )
        has_unconstrained = self._has_unconstrained_delegation(
            user_account_control
        )
        if self._get_property(props, "unconstraineddelegation", False):
            has_unconstrained = True
        has_constrained = self._has_constrained_delegation(props)
        
        constrained_targets = self._get_property(
            props, "allowedtodelegate", []
        )
        
        is_dc = self._get_property(props, "isdc", False)
        if not is_dc and "domain controller" in os.lower():
            is_dc = True

        local_admins_raw = self._collect_admin_principals(data)
        groups_raw = self._get_property(data, "GroupMembership", [])

        return Computer(
            name=name,
            domain=domain,
            object_id=object_id,
            enabled=enabled,
            operating_system=os,
            dns_hostname=dns_hostname,
            is_domain_controller=is_dc,
            has_unconstrained_delegation=has_unconstrained,
            has_constrained_delegation=has_constrained,
            constrained_delegation_targets=constrained_targets,
            local_admins=local_admins_raw,
            member_of_groups=groups_raw,
            properties=self._extract_properties(data)
        )
    
    def _parse_groups(self) -> None:
        """Parse groups from BloodHound data."""
        groups_data = self.raw_data.get(self.GROUPS_FILE, [])
        
        for group_data in groups_data:
            group = self._parse_group_object(group_data)
            self.group_id_map[group.object_id] = group
    
    def _parse_group_object(self, data: Dict[str, Any]) -> Group:
        """Parse a single group object."""
        # BloodHound JSON uses PascalCase keys
        name = self._get_property(data, "Properties.name", "")
        object_id = self._get_property(data, "ObjectIdentifier", "")
        
        # Extract domain from Properties.domain field (preferred) or from name
        domain = self._get_property(data, "Properties.domain", "")
        if not domain:
            # Try extracting from name format: GROUP@DOMAIN or GROUP.DOMAIN
            if "@" in name:
                domain = name.split("@")[1]
            elif "." in name:
                parts = name.split(".")
                if len(parts) > 1:
                    domain = ".".join(parts[1:])
        
        # Get members (stored as Members in BloodHound)
        members = self._get_property(data, "Members", [])
        member_count = len(members)
        
        return Group(
            name=name,
            domain=domain,
            object_id=object_id,
            members=members,
            member_count=member_count,
            properties=self._extract_properties(data)
        )
    
    def _resolve_memberships(self) -> None:
        """Resolve object ID references to display names after all objects are loaded."""
        for user in self.user_id_map.values():
            user.member_of_groups = [
                self._resolve_ref(g) for g in user.member_of_groups
            ]

        for computer in self.computer_id_map.values():
            computer.local_admins = [
                self._resolve_ref(a) for a in computer.local_admins
            ]
            computer.member_of_groups = [
                self._resolve_ref(g) for g in computer.member_of_groups
            ]

    def _build_object_name_map(self) -> None:
        """Build object ID to display name lookup."""
        self._object_name_map = {}
        for user in self.user_id_map.values():
            self._object_name_map[user.object_id] = user.name
        for computer in self.computer_id_map.values():
            self._object_name_map[computer.object_id] = computer.name
        for group in self.group_id_map.values():
            self._object_name_map[group.object_id] = group.name

    def _resolve_ref(self, ref) -> str:
        """Resolve a BloodHound object reference to a display name."""
        if isinstance(ref, dict):
            obj_id = ref.get("ObjectIdentifier", "")
            name = ref.get("Properties", {}).get("name", "")
            if name:
                return name
            return self._object_name_map.get(obj_id, obj_id)
        return self._object_name_map.get(ref, ref)

    def _resolve_id(self, ref) -> str:
        if isinstance(ref, dict):
            return ref.get("ObjectIdentifier", "")
        return ref

    @staticmethod
    def _collect_admin_principals(data: Dict[str, Any]) -> List:
        """Collect local admin principals from multiple BloodHound field formats."""
        principals = []
        for key in ("AdminRights", "LocalAdmins", "LocalAdminRights"):
            value = data.get(key)
            if not value:
                continue
            if isinstance(value, list):
                principals.extend(value)
            elif isinstance(value, dict):
                results = value.get("Results", value.get("results", []))
                if isinstance(results, list):
                    principals.extend(results)
        return principals

    def _append_relationship(
        self,
        seen: set,
        relationships: List[Relationship],
        source_id: str,
        source_name: str,
        source_type: str,
        target_id: str,
        target_name: str,
        target_type: str,
        rel_type: RelationshipType,
    ) -> None:
        if not source_name or not target_name:
            return
        key = (source_id or source_name, target_id or target_name, rel_type)
        if key in seen:
            return
        seen.add(key)
        relationships.append(
            Relationship(
                source_name=source_name,
                source_id=source_id,
                target_name=target_name,
                target_id=target_id,
                relationship_type=rel_type,
                source_type=source_type,
                target_type=target_type,
            )
        )

    @staticmethod
    def _extract_results_list(value) -> List:
        if isinstance(value, list):
            return value
        if isinstance(value, dict):
            if value.get("Collected") is False:
                return []
            results = value.get("Results", value.get("results", []))
            return results if isinstance(results, list) else []
        return []

    @staticmethod
    def _member_object_type(member_ref) -> str:
        if isinstance(member_ref, dict):
            obj_type = member_ref.get("ObjectType", "User")
            return obj_type.lower() if obj_type else "user"
        return "user"

    def _build_relationships(self) -> None:
        """Normalize BloodHound graph edges into Relationship objects."""
        self._build_object_name_map()
        self.relationships = []
        seen: set = set()

        for computer in self.computer_id_map.values():
            raw = self._find_raw_object(computer.object_id, self.COMPUTERS_FILE)
            for admin_ref in self._collect_admin_principals(raw):
                self._append_relationship(
                    seen,
                    self.relationships,
                    self._resolve_id(admin_ref),
                    self._resolve_ref(admin_ref),
                    self._member_object_type(admin_ref),
                    computer.object_id,
                    computer.name,
                    "computer",
                    RelationshipType.ADMIN_TO,
                )

            for user_ref in self._extract_results_list(raw.get("PSRemoteUsers")):
                self._append_relationship(
                    seen,
                    self.relationships,
                    self._resolve_id(user_ref),
                    self._resolve_ref(user_ref),
                    self._member_object_type(user_ref),
                    computer.object_id,
                    computer.name,
                    "computer",
                    RelationshipType.CAN_PSREMOTE,
                )

            for user_ref in self._extract_results_list(raw.get("RemoteDesktopUsers")):
                self._append_relationship(
                    seen,
                    self.relationships,
                    self._resolve_id(user_ref),
                    self._resolve_ref(user_ref),
                    self._member_object_type(user_ref),
                    computer.object_id,
                    computer.name,
                    "computer",
                    RelationshipType.CAN_RDP,
                )

            for session_ref in self._extract_results_list(raw.get("Sessions")):
                self._append_relationship(
                    seen,
                    self.relationships,
                    self._resolve_id(session_ref),
                    self._resolve_ref(session_ref),
                    self._member_object_type(session_ref),
                    computer.object_id,
                    computer.name,
                    "computer",
                    RelationshipType.HAS_SESSION,
                )

        for group in self.group_id_map.values():
            raw = self._find_raw_object(group.object_id, self.GROUPS_FILE)
            for member_ref in self._get_property(raw, "Members", []):
                self._append_relationship(
                    seen,
                    self.relationships,
                    self._resolve_id(member_ref),
                    self._resolve_ref(member_ref),
                    self._member_object_type(member_ref),
                    group.object_id,
                    group.name,
                    "group",
                    RelationshipType.MEMBER_OF,
                )

        for user in self.user_id_map.values():
            for group_name in user.member_of_groups:
                self._append_relationship(
                    seen,
                    self.relationships,
                    user.object_id,
                    user.name,
                    "user",
                    group_name,
                    group_name,
                    "group",
                    RelationshipType.MEMBER_OF,
                )

            admin_to = self._get_property(
                self._find_raw_object(user.object_id, self.USERS_FILE),
                "AdminTo",
                [],
            )
            for target_ref in self._extract_results_list(admin_to):
                self._append_relationship(
                    seen,
                    self.relationships,
                    user.object_id,
                    user.name,
                    "user",
                    self._resolve_id(target_ref),
                    self._resolve_ref(target_ref),
                    "computer",
                    RelationshipType.ADMIN_TO,
                )

        self._parse_acl_relationships(seen)
        self._sync_memberships_from_relationships()

    def _normalize_sid(self, sid: str) -> str:
        """Strip domain prefix from BloodHound PrincipalSID values."""
        if not sid:
            return ""
        if "S-1-" in sid and not sid.startswith("S-1-"):
            return sid[sid.index("S-1-"):]
        return sid

    def _resolve_principal(self, sid: str, principal_type: str) -> tuple:
        """Resolve ACE principal SID to (id, name, type)."""
        normalized = self._normalize_sid(sid)
        if normalized in self.user_id_map:
            user = self.user_id_map[normalized]
            return user.object_id, user.name, "user"
        if normalized in self.computer_id_map:
            computer = self.computer_id_map[normalized]
            return computer.object_id, computer.name, "computer"
        if normalized in self.group_id_map:
            group = self.group_id_map[normalized]
            return group.object_id, group.name, "group"
        if sid in self.user_id_map:
            user = self.user_id_map[sid]
            return user.object_id, user.name, "user"
        if sid in self.group_id_map:
            group = self.group_id_map[sid]
            return group.object_id, group.name, "group"

        label = WELL_KNOWN_SID_LABELS.get(normalized, normalized or sid)
        ptype = (principal_type or "unknown").lower()
        return normalized or sid, label, ptype

    def _parse_acl_relationships(self, seen: set) -> None:
        """Parse BloodHound Aces arrays into ACL relationship edges."""
        ace_sources = [
            (self.USERS_FILE, self.user_id_map, "user"),
            (self.GROUPS_FILE, self.group_id_map, "group"),
            (self.COMPUTERS_FILE, self.computer_id_map, "computer"),
        ]

        for file_type, id_map, target_type in ace_sources:
            for obj_id, obj in id_map.items():
                raw = self._find_raw_object(obj_id, file_type)
                for ace in raw.get("Aces", []):
                    right_name = ace.get("RightName", "")
                    rel_type = ACE_RIGHT_MAP.get(right_name)
                    if not rel_type:
                        continue
                    # Inherited ACEs are default admin rights — skip for performance.
                    if ace.get("IsInherited"):
                        continue

                    source_id, source_name, source_type = self._resolve_principal(
                        ace.get("PrincipalSID", ""),
                        ace.get("PrincipalType", ""),
                    )
                    self._append_relationship(
                        seen,
                        self.relationships,
                        source_id,
                        source_name,
                        source_type,
                        obj.object_id,
                        obj.name,
                        target_type,
                        rel_type,
                    )

        for domain in self.domains.values():
            raw = self._find_raw_object(domain.object_id, self.DOMAINS_FILE)
            for ace in raw.get("Aces", []):
                right_name = ace.get("RightName", "")
                rel_type = ACE_RIGHT_MAP.get(right_name)
                if not rel_type:
                    continue
                if ace.get("IsInherited"):
                    continue
                source_id, source_name, source_type = self._resolve_principal(
                    ace.get("PrincipalSID", ""),
                    ace.get("PrincipalType", ""),
                )
                self._append_relationship(
                    seen,
                    self.relationships,
                    source_id,
                    source_name,
                    source_type,
                    domain.object_id,
                    domain.name,
                    "domain",
                    rel_type,
                )

    def _sync_memberships_from_relationships(self) -> None:
        """Backfill user group membership from parsed MemberOf edges."""
        for rel in self.relationships:
            if rel.relationship_type != RelationshipType.MEMBER_OF:
                continue
            if rel.source_type != "user":
                continue
            user = self.user_id_map.get(rel.source_id)
            if not user:
                continue
            if rel.target_name not in user.member_of_groups:
                user.member_of_groups.append(rel.target_name)

    def _find_raw_object(self, object_id: str, file_type: str) -> Dict[str, Any]:
        for item in self.raw_data.get(file_type, []):
            if item.get("ObjectIdentifier") == object_id:
                return item
        return {}

    def _link_objects_to_domains(self) -> None:
        """Link parsed objects to their respective domains."""
        for user in self.user_id_map.values():
            if user.domain in self.domains:
                self.domains[user.domain].users.append(user)
        
        for computer in self.computer_id_map.values():
            if computer.domain in self.domains:
                self.domains[computer.domain].computers.append(computer)
        
        for group in self.group_id_map.values():
            if group.domain in self.domains:
                self.domains[group.domain].groups.append(group)
        
        # If no domains were parsed, create one from the data
        if not self.domains and (self.user_id_map or self.computer_id_map or self.group_id_map):
            # Infer domain from first object
            sample_domain = None
            if self.user_id_map:
                sample_domain = next(iter(self.user_id_map.values())).domain
            elif self.computer_id_map:
                sample_domain = next(iter(self.computer_id_map.values())).domain
            elif self.group_id_map:
                sample_domain = next(iter(self.group_id_map.values())).domain
            
            if sample_domain:
                self.domains[sample_domain] = Domain(
                    name=sample_domain,
                    domain_sid="",
                    object_id=""
                )
                
                for user in self.user_id_map.values():
                    if user.domain == sample_domain:
                        self.domains[sample_domain].users.append(user)
                
                for computer in self.computer_id_map.values():
                    if computer.domain == sample_domain:
                        self.domains[sample_domain].computers.append(computer)
                
                for group in self.group_id_map.values():
                    if group.domain == sample_domain:
                        self.domains[sample_domain].groups.append(group)
    
    @staticmethod
    def _get_property(data: Dict[str, Any], path: str, default: Any = None) -> Any:
        """
        Get a nested property from a dictionary using dot notation.
        
        Args:
            data: Dictionary to search
            path: Property path (e.g., "properties.name")
            default: Default value if property not found
            
        Returns:
            Property value or default
        """
        keys = path.split(".")
        current = data
        
        for key in keys:
            if isinstance(current, dict):
                current = current.get(key)
                if current is None:
                    return default
            else:
                return default
        
        return current if current is not None else default
    
    @staticmethod
    def _has_unconstrained_delegation(user_account_control: int) -> bool:
        """Check if UAC flags indicate unconstrained delegation."""
        # TRUSTED_FOR_DELEGATION = 0x80000 (524288)
        TRUSTED_FOR_DELEGATION = 0x80000
        return bool(user_account_control & TRUSTED_FOR_DELEGATION)
    
    @staticmethod
    def _has_constrained_delegation(properties: Dict[str, Any]) -> bool:
        """Check if computer has constrained delegation enabled."""
        allowed_to_delegate = properties.get("allowedtodelegate", [])
        return len(allowed_to_delegate) > 0
    
    @staticmethod
    def _extract_properties(data: Dict[str, Any]) -> Dict[str, Any]:
        """Extract all properties from a BloodHound object for storage."""
        return data.get("properties", {})
