"""
로컬 보안 스캐너 (Local Security Scanner)

이 모듈은 Windows 환경에서 컴퓨터의 보안 취약점을 점검하고 진단하는 종합 보안 스캐너입니다.
다음과 같은 보안 영역을 점검합니다:
- 시스템 정보 및 권한 확인
- Windows 업데이트 상태
- 방화벽 설정
- 열린 네트워크 포트
- 환경 변수 내 민감 정보
- 파일 시스템 권한
- 실행 중인 프로세스
- 패스워드 정책
- 시스템 및 보안 이벤트 로그 분석

작성자: Local Security Scanner Team
라이선스: MIT
"""

import sys
import os
import json
import argparse
import re
from datetime import datetime, timedelta
from pathlib import Path
import subprocess
import platform

try:
    import psutil
    from colorama import init, Fore, Style
    from tabulate import tabulate
except ImportError as e:
    print(f"필요한 패키지가 설치되지 않았습니다: {e}")
    print("다음 명령어로 설치해주세요: pip install -r requirements.txt")
    sys.exit(1)

# Colorama 초기화 (Windows)
init(autoreset=True)

class SecurityScanner:
    """
    보안 스캐너 메인 클래스
    
    이 클래스는 로컬 시스템의 보안 취약점을 검사하고 분석하는 핵심 기능을 제공합니다.
    여러 보안 검사 항목을 체계적으로 실행하고, 발견된 문제점을 분류하여
    리포트 형태로 생성합니다.
    
    Attributes:
        verbose (bool): 상세한 정보를 출력할지 여부
        results (dict): 스캔 결과를 저장하는 딕셔너리
            - scan_date: 스캔 실행 날짜/시간
            - system_info: 수집된 시스템 정보
            - issues: 치명적 보안 문제 목록
            - warnings: 경고 수준 보안 문제 목록
            - info: 정보성 메시지 목록
        critical_count (int): 발견된 치명적 문제의 개수
        warning_count (int): 발견된 경고의 개수
        info_count (int): 정보 메시지의 개수
    
    Example:
        >>> scanner = SecurityScanner(verbose=True)
        >>> scanner.run_scan()
        >>> scanner.generate_report(output_format='both')
    """
    
    def __init__(self, verbose=False):
        """
        SecurityScanner 인스턴스 초기화
        
        Args:
            verbose (bool, optional): True로 설정하면 상세한 정보를 출력합니다.
                                     기본값은 False입니다.
        """
        self.verbose = verbose
        self.results = {
            'scan_date': datetime.now().isoformat(),
            'system_info': {},
            'issues': [],
            'warnings': [],
            'info': [],
            'log_analysis': {
                'failed_logins': [],
                'security_events': [],
                'system_errors': []
            }
        }
        self.critical_count = 0
        self.warning_count = 0
        self.info_count = 0

    def log_issue(self, level, category, title, description, recommendation=None):
        """
        보안 이슈를 발견했을 때 결과에 기록하는 메서드
        
        발견된 보안 문제를 심각도(level)에 따라 분류하여 results 딕셔너리에 저장합니다.
        치명적(CRITICAL), 경고(WARNING), 정보(INFO) 세 가지 레벨로 구분됩니다.
        
        Args:
            level (str): 이슈의 심각도. 'CRITICAL', 'WARNING', 'INFO' 중 하나
            category (str): 이슈의 카테고리 (예: '방화벽', '네트워크 포트', '환경 변수')
            title (str): 이슈의 제목
            description (str): 이슈에 대한 상세 설명
            recommendation (str, optional): 문제 해결을 위한 권장사항. 기본값은 None
        
        Returns:
            None
        
        Note:
            이 메서드는 자동으로 critical_count, warning_count, info_count를 업데이트합니다.
        """
        issue = {
            'level': level,
            'category': category,
            'title': title,
            'description': description,
            'recommendation': recommendation
        }
        
        if level == 'CRITICAL':
            self.results['issues'].append(issue)
            self.critical_count += 1
        elif level == 'WARNING':
            self.results['warnings'].append(issue)
            self.warning_count += 1
        else:
            self.results['info'].append(issue)
            self.info_count += 1

    def check_admin_privileges(self):
        """
        현재 실행 중인 프로세스가 관리자 권한으로 실행되고 있는지 확인
        
        Windows 시스템에서는 'net session' 명령어를 사용하여 관리자 권한을 확인합니다.
        관리자 권한이 없으면 일부 시스템 정보 확인이 제한될 수 있으므로 경고를 발생시킵니다.
        
        Returns:
            bool: 관리자 권한이 있으면 True, 없으면 False
        
        Note:
            일부 보안 검사(예: Windows 업데이트, 패스워드 정책 등)는 관리자 권한이 필요할 수 있습니다.
        """
        try:
            is_admin = os.getuid() == 0 if platform.system() != 'Windows' else subprocess.run(
                ['net', 'session'], 
                capture_output=True, 
                check=False
            ).returncode == 0
            self.results['system_info']['is_admin'] = is_admin
            
            if not is_admin:
                self.log_issue(
                    'WARNING',
                    '시스템 권한',
                    '관리자 권한 없음',
                    '일부 시스템 정보 확인이 제한될 수 있습니다.',
                    '관리자 권한으로 실행하면 더 정확한 진단이 가능합니다.'
                )
            return is_admin
        except Exception as e:
            if self.verbose:
                print(f"관리자 권한 확인 중 오류: {e}")
            return False

    def check_system_info(self):
        """
        시스템의 기본 정보를 수집하여 results에 저장
        
        수집하는 정보:
        - 운영체제 플랫폼 정보
        - 시스템 릴리즈 및 버전
        - 프로세서 정보
        - CPU 코어 수
        - 총 메모리 용량 (GB)
        
        Returns:
            None
        
        Note:
            수집된 정보는 results['system_info']에 저장되며, 리포트 생성 시 표시됩니다.
            정보 수집 실패 시 WARNING 레벨 이슈가 기록됩니다.
        """
        print(f"{Fore.CYAN}[1/9] 시스템 정보 수집 중...{Style.RESET_ALL}")
        try:
            self.results['system_info'] = {
                'platform': platform.platform(),
                'system': platform.system(),
                'release': platform.release(),
                'version': platform.version(),
                'machine': platform.machine(),
                'processor': platform.processor(),
                'cpu_count': psutil.cpu_count(),
                'memory_total_gb': round(psutil.virtual_memory().total / (1024**3), 2)
            }
            
            if self.verbose:
                print(f"  OS: {platform.system()} {platform.release()}")
                print(f"  CPU 코어: {psutil.cpu_count()}")
                print(f"  메모리: {round(psutil.virtual_memory().total / (1024**3), 2)} GB")
        except Exception as e:
            self.log_issue('WARNING', '시스템 정보', '시스템 정보 수집 실패', str(e))

    def check_windows_updates(self):
        """
        Windows 업데이트 설치 상태를 확인
        
        Windows에서만 작동하며, PowerShell을 통해 최근 설치된 Windows 업데이트(HotFix)를 확인합니다.
        업데이트 정보가 없거나 확인할 수 없으면 경고를 발생시킵니다.
        
        Returns:
            None
        
        Note:
            - Windows가 아닌 시스템에서는 INFO 레벨 메시지를 기록합니다
            - WMI(Windows Management Instrumentation)를 사용하여 업데이트 정보를 조회합니다
            - 타임아웃은 10초로 설정되어 있습니다
        """
        print(f"{Fore.CYAN}[2/9] Windows 업데이트 상태 확인 중...{Style.RESET_ALL}")
        try:
            if platform.system() != 'Windows':
                self.log_issue('INFO', '업데이트', 'Windows가 아님', 'Windows 업데이트 확인은 Windows에서만 가능합니다.')
                return
            
            # Windows 업데이트 확인 (WUApiCOM 사용)
            result = subprocess.run(
                ['powershell', '-Command', 
                 'Get-WmiObject -Class Win32_QuickFixEngineering | Select-Object -Last 1 | Format-List HotFixID, InstalledOn'],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode == 0 and result.stdout.strip():
                last_update = result.stdout.strip()
                self.log_issue(
                    'INFO',
                    '업데이트',
                    'Windows 업데이트 정보',
                    f'마지막 업데이트: {last_update}',
                    '정기적으로 Windows Update를 확인하고 최신 업데이트를 설치하세요.'
                )
            else:
                self.log_issue(
                    'WARNING',
                    '업데이트',
                    'Windows 업데이트 정보 확인 실패',
                    '업데이트 상태를 확인할 수 없습니다.',
                    'Windows Update 설정을 확인하고 최신 업데이트를 설치하세요.'
                )
        except subprocess.TimeoutExpired:
            self.log_issue('WARNING', '업데이트', '업데이트 확인 타임아웃', '업데이트 확인에 시간이 너무 오래 걸렸습니다.')
        except Exception as e:
            self.log_issue('WARNING', '업데이트', '업데이트 확인 오류', str(e))

    def check_firewall(self):
        """
        Windows 방화벽의 활성화 상태를 확인
        
        netsh 명령어를 사용하여 Windows 고급 방화벽의 모든 프로필 상태를 확인합니다.
        방화벽이 비활성화되어 있으면 치명적(CRITICAL) 보안 문제로 분류합니다.
        
        Returns:
            None
        
        Note:
            - 방화벽이 비활성화되어 있으면 시스템이 외부 공격에 노출될 위험이 높습니다
            - Windows가 아닌 시스템에서는 INFO 레벨 메시지를 기록합니다
            - 확인 시간 초과 시 경고를 발생시킵니다
        """
        print(f"{Fore.CYAN}[3/9] 방화벽 상태 확인 중...{Style.RESET_ALL}")
        try:
            if platform.system() != 'Windows':
                self.log_issue('INFO', '방화벽', 'Windows가 아님', 'Windows 방화벽 확인은 Windows에서만 가능합니다.')
                return
            
            result = subprocess.run(
                ['netsh', 'advfirewall', 'show', 'allprofiles', 'state'],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            if 'ON' in result.stdout:
                self.log_issue('INFO', '방화벽', 'Windows 방화벽 활성화됨', 'Windows 방화벽이 활성화되어 있습니다.')
            elif 'OFF' in result.stdout:
                self.log_issue(
                    'CRITICAL',
                    '방화벽',
                    'Windows 방화벽 비활성화됨',
                    'Windows 방화벽이 비활성화되어 있어 시스템이 공격에 노출될 수 있습니다.',
                    '제어판 > 시스템 및 보안 > Windows Defender 방화벽에서 방화벽을 활성화하세요.'
                )
            else:
                self.log_issue('WARNING', '방화벽', '방화벽 상태 확인 실패', '방화벽 상태를 확인할 수 없습니다.')
        except Exception as e:
            self.log_issue('WARNING', '방화벽', '방화벽 확인 오류', str(e))

    def check_open_ports(self):
        """
        현재 시스템에서 열려있는 네트워크 포트를 확인하고 위험한 포트를 검사
        
        psutil을 사용하여 현재 LISTEN 상태인 모든 포트를 확인하고,
        알려진 위험한 포트 목록과 비교합니다. 위험한 포트가 발견되면
        심각도에 따라 CRITICAL 또는 WARNING으로 분류합니다.
        
        검사하는 위험한 포트:
        - 포트 21: FTP (암호화되지 않은 파일 전송)
        - 포트 23: Telnet (암호화되지 않은 원격 접속)
        - 포트 135: RPC (잠재적 취약점)
        - 포트 139: NetBIOS (잠재적 취약점)
        - 포트 445: SMB (WannaCry 등 랜섬웨어 공격 대상)
        - 포트 1433: SQL Server (데이터베이스 노출 위험) - CRITICAL
        - 포트 3306: MySQL (데이터베이스 노출 위험)
        - 포트 3389: RDP (무차별 대입 공격 위험) - CRITICAL
        - 포트 5432: PostgreSQL (데이터베이스 노출 위험)
        
        Returns:
            None
        
        Note:
            - verbose 모드에서 모든 열린 포트 목록을 출력합니다
            - 포트를 사용하는 프로세스의 이름과 PID도 함께 기록됩니다
        """
        print(f"{Fore.CYAN}[4/9] 열린 포트 확인 중...{Style.RESET_ALL}")
        try:
            dangerous_ports = {
                21: 'FTP - 암호화되지 않은 파일 전송',
                23: 'Telnet - 암호화되지 않은 원격 접속',
                135: 'RPC - 잠재적 취약점',
                139: 'NetBIOS - 잠재적 취약점',
                445: 'SMB - 잠재적 취약점 (WannaCry 등)',
                1433: 'SQL Server - 데이터베이스 노출 위험',
                3306: 'MySQL - 데이터베이스 노출 위험',
                3389: 'RDP - 원격 데스크톱 (무차별 대입 공격 위험)',
                5432: 'PostgreSQL - 데이터베이스 노출 위험'
            }
            
            connections = psutil.net_connections(kind='inet')
            open_ports = {}
            
            for conn in connections:
                if conn.status == 'LISTEN' and conn.laddr:
                    port = conn.laddr.port
                    try:
                        proc = psutil.Process(conn.pid)
                        proc_name = proc.name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        proc_name = 'Unknown'
                    
                    if port not in open_ports:
                        open_ports[port] = {
                            'process': proc_name,
                            'pid': conn.pid
                        }
            
            for port, info in open_ports.items():
                if port in dangerous_ports:
                    self.log_issue(
                        'CRITICAL' if port in [3389, 1433, 3306, 5432] else 'WARNING',
                        '네트워크 포트',
                        f'위험한 포트 열림: {port} ({dangerous_ports[port]})',
                        f'포트 {port}가 열려있습니다. 프로세스: {info["process"]} (PID: {info["pid"]})',
                        f'포트 {port}가 필요하지 않다면 닫거나, 방화벽 규칙을 설정하여 접근을 제한하세요.'
                    )
                elif self.verbose:
                    print(f"  포트 {port} 열림: {info['process']}")
            
            if not open_ports:
                self.log_issue('INFO', '네트워크 포트', '열린 포트 없음', '현재 리스닝 중인 포트가 없습니다.')
            
        except Exception as e:
            self.log_issue('WARNING', '네트워크 포트', '포트 확인 오류', str(e))

    def check_environment_variables(self):
        """
        시스템 환경 변수에서 민감한 정보가 저장되어 있는지 검사
        
        환경 변수 이름에 민감 정보를 나타내는 키워드가 포함되어 있는지 확인합니다.
        발견된 민감 정보는 치명적(CRITICAL) 보안 문제로 분류됩니다.
        
        검사하는 민감 정보 패턴:
        - password, passwd: 패스워드
        - secret: 시크릿 키
        - api_key: API 키
        - token: 인증 토큰
        - credential: 인증 정보
        
        Returns:
            None
        
        Security Note:
            환경 변수에 민감 정보를 저장하는 것은 보안상 매우 위험합니다.
            환경 변수는 모든 프로세스에서 접근 가능하며, 메모리 덤프나 프로세스 검사 도구로
            쉽게 노출될 수 있습니다. 민감 정보는 암호화된 설정 파일이나
            운영체제의 안전한 자격 증명 저장소를 사용해야 합니다.
        """
        print(f"{Fore.CYAN}[5/9] 환경 변수 검사 중...{Style.RESET_ALL}")
        try:
            sensitive_patterns = {
                'password': '패스워드',
                'secret': '시크릿 키',
                'api_key': 'API 키',
                'token': '토큰',
                'credential': '인증 정보',
                'passwd': '패스워드'
            }
            
            env_vars = os.environ
            found_sensitive = False
            
            for key, value in env_vars.items():
                key_lower = key.lower()
                for pattern, description in sensitive_patterns.items():
                    if pattern in key_lower and value:
                        self.log_issue(
                            'CRITICAL',
                            '환경 변수',
                            f'환경 변수에 민감 정보 발견: {key}',
                            f'{description}가 환경 변수에 저장되어 있습니다.',
                            '환경 변수에 민감 정보를 저장하지 마세요. 안전한 저장소나 설정 파일을 사용하세요.'
                        )
                        found_sensitive = True
                        break
            
            if not found_sensitive and self.verbose:
                self.log_issue('INFO', '환경 변수', '민감 정보 없음', '환경 변수에서 민감 정보를 발견하지 못했습니다.')
        except Exception as e:
            self.log_issue('WARNING', '환경 변수', '환경 변수 검사 오류', str(e))

    def check_file_permissions(self):
        """
        사용자 홈 디렉토리에서 민감한 파일의 존재 여부를 확인
        
        SSH 개인 키, AWS 자격 증명 등 민감한 파일이 제대로 보호되고 있는지 확인합니다.
        Windows 환경에서는 파일 권한 확인이 제한적이므로, 파일의 존재 여부만 확인합니다.
        
        검사하는 파일 경로:
        - ~/.ssh/id_rsa: SSH RSA 개인 키
        - ~/.ssh/id_dsa: SSH DSA 개인 키
        - ~/.ssh/authorized_keys: SSH 승인된 공개 키 목록
        - ~/.aws/credentials: AWS 자격 증명 파일
        
        Returns:
            None
        
        Note:
            - 발견된 민감 파일에 대해서는 적절한 권한 설정을 권장합니다
            - SSH 키 파일은 소유자만 읽을 수 있도록 권한을 설정해야 합니다 (chmod 600)
            - AWS 자격 증명은 암호화된 저장소나 환경 변수 관리 도구 사용을 권장합니다
        """
        print(f"{Fore.CYAN}[6/9] 파일 권한 검사 중...{Style.RESET_ALL}")
        try:
            # 사용자 홈 디렉토리의 중요한 파일 확인
            home_dir = Path.home()
            sensitive_paths = [
                home_dir / '.ssh' / 'id_rsa',
                home_dir / '.ssh' / 'id_dsa',
                home_dir / '.ssh' / 'authorized_keys',
                home_dir / '.aws' / 'credentials',
            ]
            
            for path in sensitive_paths:
                if path.exists():
                    try:
                        stat_info = path.stat()
                        # Windows에서는 파일 권한 확인이 제한적
                        self.log_issue(
                            'WARNING',
                            '파일 권한',
                            f'민감한 파일 존재: {path}',
                            f'민감한 파일이 발견되었습니다: {path}',
                            '이 파일의 권한을 확인하고, 필요시 암호화하거나 안전한 위치로 이동하세요.'
                        )
                    except Exception as e:
                        if self.verbose:
                            print(f"  {path} 권한 확인 실패: {e}")
        except Exception as e:
            self.log_issue('WARNING', '파일 권한', '파일 권한 검사 오류', str(e))

    def check_running_processes(self):
        """
        현재 실행 중인 프로세스 중 보안 관련 도구나 의심스러운 프로세스를 검사
        
        보안 분석 도구나 네트워크 모니터링 도구가 실행 중인지 확인합니다.
        이러한 도구들은 합법적인 용도로도 사용되지만, 악의적인 목적으로도 사용될 수 있으므로
        경고를 발생시킵니다.
        
        검사하는 의심스러운 프로세스:
        - mimikatz: 자격 증명 추출 도구 (악성 소프트웨어에서 자주 사용)
        - wireshark: 네트워크 패킷 캡처 도구
        - nmap: 네트워크 스캔 도구
        - netcat, nc: 네트워크 유틸리티 (백도어로 악용 가능)
        - putty: 원격 접속 도구
        - winpcap, packetcapture: 패킷 캡처 라이브러리
        
        Returns:
            None
        
        Note:
            - 이러한 도구들이 실행 중이어도 반드시 악의적이지는 않습니다
            - 사용자가 의도적으로 실행한 것인지 확인해야 합니다
            - verbose 모드에서는 실행 중인 고유 프로세스 수를 표시합니다
        """
        print(f"{Fore.CYAN}[7/9] 실행 중인 프로세스 검사 중...{Style.RESET_ALL}")
        try:
            suspicious_processes = [
                'mimikatz', 'wireshark', 'nmap', 'netcat', 'nc',
                'putty', 'winpcap', 'packetcapture'
            ]
            
            processes = []
            for proc in psutil.process_iter(['pid', 'name']):
                try:
                    proc_name = proc.info['name'].lower()
                    processes.append(proc_name)
                    
                    for suspicious in suspicious_processes:
                        if suspicious in proc_name:
                            self.log_issue(
                                'WARNING',
                                '프로세스',
                                f'의심스러운 프로세스 실행: {proc.info["name"]}',
                                f'보안 관련 도구가 실행 중입니다. (PID: {proc.info["pid"]})',
                                '이 프로세스가 의도적으로 실행된 것인지 확인하세요.'
                            )
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            
            if self.verbose:
                unique_processes = set(processes)
                print(f"  실행 중인 고유 프로세스 수: {len(unique_processes)}")
        except Exception as e:
            self.log_issue('WARNING', '프로세스', '프로세스 검사 오류', str(e))

    def check_log_files(self):
        """
        Windows 이벤트 로그를 분석하여 보안 관련 이벤트를 검사
        
        Windows Event Log에서 보안 및 시스템 이벤트를 분석합니다.
        다음과 같은 보안 이벤트를 확인합니다:
        - 실패한 로그인 시도 (무차별 대입 공격 탐지)
        - 보안 로그 삭제 시도
        - 계정 권한 변경
        - 시스템 오류 및 크래시
        - 서비스 시작/중지 이벤트
        - 파일 접근 거부 이벤트
        
        분석하는 이벤트 로그:
        - Security: 보안 관련 이벤트 (로그인, 권한 변경 등)
        - System: 시스템 이벤트 (서비스, 드라이버 등)
        - Application: 애플리케이션 이벤트
        
        Returns:
            None
        
        Note:
            - Windows가 아닌 시스템에서는 INFO 레벨 메시지를 기록합니다
            - 관리자 권한이 필요할 수 있습니다
            - 최근 24시간 내 이벤트를 분석합니다
            - PowerShell을 사용하여 이벤트 로그를 조회합니다
        """
        print(f"{Fore.CYAN}[9/9] 로그 파일 분석 중...{Style.RESET_ALL}")
        try:
            if platform.system() != 'Windows':
                self.log_issue('INFO', '로그 분석', 'Windows가 아님', 'Windows 이벤트 로그 분석은 Windows에서만 가능합니다.')
                return
            
            # 최근 24시간 계산
            time_threshold = datetime.now() - timedelta(hours=24)
            time_threshold_str = time_threshold.strftime('%Y-%m-%dT%H:%M:%S')
            
            # 1. 실패한 로그인 시도 확인 (Security Event ID 4625)
            self._analyze_failed_logins(time_threshold_str)
            
            # 2. 보안 로그 삭제 시도 확인 (Security Event ID 1102)
            self._analyze_log_clearing()
            
            # 3. 계정 권한 변경 확인 (Security Event ID 4704, 4705)
            self._analyze_account_changes(time_threshold_str)
            
            # 4. 시스템 오류 확인 (System Event ID 6008, 1074)
            self._analyze_system_errors(time_threshold_str)
            
            # 5. 의심스러운 서비스 시작 확인
            self._analyze_service_events(time_threshold_str)
            
        except Exception as e:
            self.log_issue('WARNING', '로그 분석', '로그 파일 분석 오류', str(e))
    
    def _analyze_failed_logins(self, time_threshold):
        """
        실패한 로그인 시도를 분석하여 무차별 대입 공격(Brute Force Attack)을 탐지
        
        Windows Security 이벤트 로그에서 Event ID 4625 (실패한 로그인 시도)를 조회하여
        최근 24시간 내 발생한 실패한 로그인 시도를 분석합니다.
        과도한 실패 시도가 발견되면 공격 가능성을 경고합니다.
        
        Args:
            time_threshold (str): 이 시간 이후의 이벤트만 분석 (ISO 형식: YYYY-MM-DDTHH:MM:SS)
        
        Returns:
            None
        
        Note:
            - 10회 이상의 실패 시도는 CRITICAL 레벨로 분류
            - 5회 이상의 실패 시도는 WARNING 레벨로 분류
            - 최대 100개의 이벤트를 조회하지만 결과에는 10개만 저장
            - PowerShell Get-WinEvent를 사용하여 이벤트 로그를 조회
        """
        try:
            # PowerShell을 사용하여 실패한 로그인 시도 조회
            ps_command = f'''
                Get-WinEvent -FilterHashtable @{{
                    LogName='Security'
                    ID=4625
                    StartTime=[DateTime]::Parse("{time_threshold}")
                }} -ErrorAction SilentlyContinue | 
                Select-Object -First 100 -Property TimeCreated, Message | 
                ConvertTo-Json -Depth 2
            '''
            
            result = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=15
            )
            
            if result.returncode == 0 and result.stdout.strip():
                try:
                    events = json.loads(result.stdout)
                    if not isinstance(events, list):
                        events = [events]
                    
                    failed_count = len(events)
                    if failed_count > 0:
                        # 최근 24시간 내 실패한 로그인 시도가 10회 이상이면 경고
                        if failed_count >= 10:
                            self.log_issue(
                                'CRITICAL',
                                '로그 분석',
                                f'과도한 실패한 로그인 시도: {failed_count}회',
                                f'최근 24시간 동안 {failed_count}회의 실패한 로그인 시도가 발견되었습니다. 무차별 대입 공격일 가능성이 있습니다.',
                                '계정 잠금 정책을 활성화하고, RDP 등의 원격 접속 서비스를 제한하거나 VPN을 사용하세요.'
                            )
                        elif failed_count >= 5:
                            self.log_issue(
                                'WARNING',
                                '로그 분석',
                                f'실패한 로그인 시도 다수: {failed_count}회',
                                f'최근 24시간 동안 {failed_count}회의 실패한 로그인 시도가 발견되었습니다.',
                                '로그인 시도를 모니터링하고 의심스러운 IP 주소를 차단하세요.'
                            )
                        
                        # 실패한 로그인 시도 세부 정보 저장
                        self.results['log_analysis']['failed_logins'] = [
                            {
                                'time': str(event.get('TimeCreated', 'Unknown')),
                                'message': event.get('Message', '')[:200]  # 메시지 처음 200자만
                            }
                            for event in events[:10]  # 최대 10개만 저장
                        ]
                except json.JSONDecodeError:
                    pass
        except subprocess.TimeoutExpired:
            self.log_issue('WARNING', '로그 분석', '로그인 시도 분석 타임아웃', '로그 분석에 시간이 너무 오래 걸렸습니다.')
        except Exception as e:
            if self.verbose:
                print(f"  실패한 로그인 분석 중 오류: {e}")
    
    def _analyze_log_clearing(self):
        """
        보안 이벤트 로그 삭제 시도를 감지
        
        Windows Security 이벤트 로그에서 Event ID 1102 (보안 로그 삭제)를 조회하여
        로그 삭제 시도를 확인합니다. 로그 삭제는 공격자가 자신의 활동을 숨기기 위해
        수행하는 일반적인 행위이므로 CRITICAL 레벨 이슈로 분류합니다.
        
        Returns:
            None
        
        Security Note:
            보안 로그가 삭제되었다는 것은 시스템이 공격당했거나 공격 시도가 있었음을
            의미할 수 있습니다. 즉시 조사가 필요합니다.
        """
        try:
            ps_command = '''
                Get-WinEvent -FilterHashtable @{
                    LogName='Security'
                    ID=1102
                } -MaxEvents 10 -ErrorAction SilentlyContinue |
                Select-Object -First 1 -Property TimeCreated, Message |
                ConvertTo-Json -Depth 2
            '''
            
            result = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode == 0 and result.stdout.strip():
                try:
                    events = json.loads(result.stdout)
                    if not isinstance(events, list):
                        events = [events] if events else []
                    
                    if events:
                        self.log_issue(
                            'CRITICAL',
                            '로그 분석',
                            '보안 로그 삭제 감지',
                            '보안 이벤트 로그가 삭제되었습니다. 이는 악의적인 활동을 숨기기 위한 시도일 수 있습니다.',
                            '누가 언제 로그를 삭제했는지 조사하고, 로그 삭제 권한을 제한하세요.'
                        )
                except json.JSONDecodeError:
                    pass
        except Exception as e:
            if self.verbose:
                print(f"  로그 삭제 분석 중 오류: {e}")
    
    def _analyze_account_changes(self, time_threshold):
        """
        계정 권한 변경 이벤트를 분석하여 의심스러운 활동을 탐지
        
        Windows Security 이벤트 로그에서 계정 권한 관련 이벤트를 조회합니다.
        다음과 같은 이벤트를 확인합니다:
        - Event ID 4704: 사용자 권한 할당
        - Event ID 4705: 사용자 권한 제거
        - Event ID 4728: 전역 그룹 멤버 추가
        - Event ID 4729: 전역 그룹 멤버 제거
        - Event ID 4732: 로컬 그룹 멤버 추가
        - Event ID 4733: 로컬 그룹 멤버 제거
        - Event ID 4756: 유니버설 그룹 멤버 추가
        - Event ID 4757: 유니버설 그룹 멤버 제거
        
        Args:
            time_threshold (str): 이 시간 이후의 이벤트만 분석 (ISO 형식)
        
        Returns:
            None
        
        Note:
            - 5건 이상의 계정 변경이 발견되면 WARNING 레벨로 분류
            - 모든 계정 변경이 승인된 것인지 확인해야 합니다
        """
        try:
            ps_command = f'''
                Get-WinEvent -FilterHashtable @{{
                    LogName='Security'
                    ID=@(4704,4705,4728,4729,4732,4733,4756,4757)
                    StartTime=[DateTime]::Parse("{time_threshold}")
                }} -ErrorAction SilentlyContinue |
                Select-Object -First 20 -Property TimeCreated, Id, Message |
                ConvertTo-Json -Depth 2
            '''
            
            result = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode == 0 and result.stdout.strip():
                try:
                    events = json.loads(result.stdout)
                    if not isinstance(events, list):
                        events = [events] if events else []
                    
                    if len(events) > 0:
                        account_change_count = len(events)
                        if account_change_count >= 5:
                            self.log_issue(
                                'WARNING',
                                '로그 분석',
                                f'계정 권한 변경 다수: {account_change_count}건',
                                f'최근 24시간 동안 {account_change_count}건의 계정 권한 변경이 발견되었습니다.',
                                '모든 계정 변경 사항이 승인된 것인지 확인하세요.'
                            )
                        
                        self.results['log_analysis']['security_events'].extend([
                            {
                                'time': str(event.get('TimeCreated', 'Unknown')),
                                'event_id': event.get('Id', 'Unknown'),
                                'message': event.get('Message', '')[:150]
                            }
                            for event in events[:10]
                        ])
                except json.JSONDecodeError:
                    pass
        except Exception as e:
            if self.verbose:
                print(f"  계정 변경 분석 중 오류: {e}")
    
    def _analyze_system_errors(self, time_threshold):
        """
        시스템 오류 및 경고 이벤트를 분석하여 시스템 안정성 문제를 탐지
        
        Windows System 이벤트 로그에서 Error(레벨 2)와 Warning(레벨 3) 이벤트를 조회합니다.
        과도한 시스템 오류는 시스템 안정성 문제나 악성 소프트웨어의 존재를 나타낼 수 있습니다.
        
        Args:
            time_threshold (str): 이 시간 이후의 이벤트만 분석 (ISO 형식)
        
        Returns:
            None
        
        Note:
            - 20건 이상의 시스템 오류가 발견되면 WARNING 레벨로 분류
            - 최대 50개의 이벤트를 조회하지만 결과에는 20개만 저장
            - 시스템 오류는 하드웨어 문제, 드라이버 문제, 악성 소프트웨어 등 다양한 원인이 있을 수 있습니다
        """
        try:
            ps_command = f'''
                Get-WinEvent -FilterHashtable @{{
                    LogName='System'
                    Level=@(2,3)  # Error, Warning
                    StartTime=[DateTime]::Parse("{time_threshold}")
                }} -ErrorAction SilentlyContinue |
                Select-Object -First 50 -Property TimeCreated, Id, LevelDisplayName, Message |
                ConvertTo-Json -Depth 2
            '''
            
            result = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode == 0 and result.stdout.strip():
                try:
                    events = json.loads(result.stdout)
                    if not isinstance(events, list):
                        events = [events] if events else []
                    
                    error_count = len([e for e in events if e.get('LevelDisplayName') == 'Error'])
                    warning_count = len([e for e in events if e.get('LevelDisplayName') == 'Warning'])
                    
                    if error_count >= 20:
                        self.log_issue(
                            'WARNING',
                            '로그 분석',
                            f'시스템 오류 다수: {error_count}건',
                            f'최근 24시간 동안 {error_count}건의 시스템 오류가 발생했습니다. 시스템 안정성 문제가 있을 수 있습니다.',
                            '이벤트 뷰어에서 오류 내용을 확인하고 원인을 파악하세요.'
                        )
                    
                    if error_count > 0 or warning_count > 0:
                        self.results['log_analysis']['system_errors'].extend([
                            {
                                'time': str(event.get('TimeCreated', 'Unknown')),
                                'level': event.get('LevelDisplayName', 'Unknown'),
                                'event_id': event.get('Id', 'Unknown'),
                                'message': event.get('Message', '')[:200]
                            }
                            for event in events[:20]
                        ])
                except json.JSONDecodeError:
                    pass
        except Exception as e:
            if self.verbose:
                print(f"  시스템 오류 분석 중 오류: {e}")
    
    def _analyze_service_events(self, time_threshold):
        """
        시스템 서비스 관련 이벤트를 분석하여 의심스러운 서비스 설치/시작을 탐지
        
        Windows System 이벤트 로그에서 서비스 관련 이벤트를 조회합니다.
        특히 Event ID 7045 (서비스가 로컬 시스템에 설치됨)를 중점적으로 확인합니다.
        새로운 서비스가 설치되는 것은 정상적인 업데이트일 수도 있지만,
        악성 소프트웨어가 백도어로 설치될 수도 있으므로 주의가 필요합니다.
        
        확인하는 이벤트:
        - Event ID 7034: 서비스가 예기치 않게 종료됨
        - Event ID 7035: 서비스 시작/중지 요청
        - Event ID 7040: 서비스 시작 유형 변경
        - Event ID 7045: 서비스가 로컬 시스템에 설치됨 (의심 대상)
        
        Args:
            time_threshold (str): 이 시간 이후의 이벤트만 분석 (ISO 형식)
        
        Returns:
            None
        
        Security Note:
            새로 설치된 서비스는 반드시 검증해야 합니다. 특히 다음을 확인하세요:
            - 서비스의 실행 파일 경로
            - 서비스 설명 및 제조사
            - 서비스 시작 유형 (자동 시작인지 확인)
            - 서비스가 실행 중인지 확인
        """
        try:
            # 시스템 서비스가 아닌 서비스 시작 확인
            ps_command = f'''
                Get-WinEvent -FilterHashtable @{{
                    LogName='System'
                    ID=@(7034,7035,7040,7045)
                    StartTime=[DateTime]::Parse("{time_threshold}")
                }} -ErrorAction SilentlyContinue |
                Select-Object -First 30 -Property TimeCreated, Id, Message |
                ConvertTo-Json -Depth 2
            '''
            
            result = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode == 0 and result.stdout.strip():
                try:
                    events = json.loads(result.stdout)
                    if not isinstance(events, list):
                        events = [events] if events else []
                    
                    # Event ID 7045: 서비스가 로컬 시스템에 설치됨 (의심스러울 수 있음)
                    suspicious_events = [e for e in events if e.get('Id') == 7045]
                    
                    if len(suspicious_events) > 0:
                        self.log_issue(
                            'WARNING',
                            '로그 분석',
                            f'새 서비스 설치 감지: {len(suspicious_events)}건',
                            f'최근 24시간 동안 {len(suspicious_events)}건의 새 서비스 설치가 발견되었습니다.',
                            '설치된 서비스가 승인된 것인지 확인하고, 의심스러운 서비스를 중지하세요.'
                        )
                except json.JSONDecodeError:
                    pass
        except Exception as e:
            if self.verbose:
                print(f"  서비스 이벤트 분석 중 오류: {e}")
    
    def check_password_policy(self):
        """
        Windows 시스템의 패스워드 정책 설정을 확인
        
        'net accounts' 명령어를 사용하여 패스워드 최소 길이 등의 정책을 확인합니다.
        패스워드 최소 길이가 8자 미만이면 보안이 약하다고 판단하여 경고를 발생시킵니다.
        
        확인하는 정책:
        - 최소 패스워드 길이 (권장: 8자 이상)
        - 패스워드 만료 기간
        - 패스워드 복잡도 요구사항
        - 계정 잠금 정책
        
        Returns:
            None
        
        Note:
            - Windows가 아닌 시스템에서는 INFO 레벨 메시지를 기록합니다
            - 관리자 권한이 필요할 수 있습니다
            - 패스워드 정책은 보안의 기본이므로 적절히 설정되어야 합니다
        
        Security Best Practices:
            - 최소 패스워드 길이: 12자 이상 권장
            - 패스워드 복잡도: 대소문자, 숫자, 특수문자 포함
            - 패스워드 만료: 90일 이하 권장
            - 계정 잠금: 5회 실패 후 계정 잠금 권장
        """
        print(f"{Fore.CYAN}[8/9] 패스워드 정책 확인 중...{Style.RESET_ALL}")
        try:
            if platform.system() != 'Windows':
                self.log_issue('INFO', '패스워드 정책', 'Windows가 아님', '패스워드 정책 확인은 Windows에서만 가능합니다.')
                return
            
            result = subprocess.run(
                ['net', 'accounts'],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            if result.returncode == 0:
                output = result.stdout
                if 'Minimum password length' in output:
                    min_length = [line for line in output.split('\n') if 'Minimum password length' in line]
                    if min_length:
                        length = min_length[0].split(':')[-1].strip()
                        try:
                            if int(length) < 8:
                                self.log_issue(
                                    'WARNING',
                                    '패스워드 정책',
                                    f'패스워드 최소 길이가 짧음: {length}자',
                                    f'현재 패스워드 최소 길이는 {length}자입니다.',
                                    '최소 8자 이상으로 패스워드 정책을 변경하세요. (net accounts /minpwlen:8)'
                                )
                        except ValueError:
                            pass
                
                self.log_issue('INFO', '패스워드 정책', '패스워드 정책 정보', output)
            else:
                self.log_issue('WARNING', '패스워드 정책', '패스워드 정책 확인 실패', '관리자 권한이 필요할 수 있습니다.')
        except Exception as e:
            self.log_issue('WARNING', '패스워드 정책', '패스워드 정책 확인 오류', str(e))

    def generate_html_report(self):
        """
        HTML 형식의 상세 보안 스캔 리포트를 생성
        
        스캔 결과를 시각적으로 보기 좋은 HTML 리포트로 변환합니다.
        CSS를 사용하여 카드 형식의 레이아웃으로 구성되며, 심각도별로 색상을 구분합니다.
        
        리포트에 포함되는 내용:
        - 요약 통계 (치명적 문제, 경고, 정보 개수)
        - 시스템 정보 테이블
        - 치명적 문제 상세 목록 (빨간색 테마)
        - 경고 상세 목록 (주황색 테마)
        - 정보 상세 목록 (녹색 테마)
        - 각 이슈별 권장사항
        - 스캔 실행 시간
        
        Returns:
            str: 완성된 HTML 리포트의 문자열
        
        Note:
            - 이 메서드는 generate_report() 메서드에서 호출됩니다
            - 생성된 HTML은 파일로 저장되어 브라우저에서 열어볼 수 있습니다
        """
        html_content = f"""<!DOCTYPE html>
<html lang="ko">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>보안 스캔 리포트 - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            padding: 30px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }}
        h1 {{
            color: #333;
            border-bottom: 3px solid #4CAF50;
            padding-bottom: 10px;
        }}
        .summary {{
            display: flex;
            gap: 20px;
            margin: 30px 0;
            flex-wrap: wrap;
        }}
        .summary-card {{
            flex: 1;
            min-width: 200px;
            padding: 20px;
            border-radius: 8px;
            text-align: center;
            color: white;
            font-weight: bold;
        }}
        .summary-card.critical {{
            background: linear-gradient(135deg, #f44336, #d32f2f);
        }}
        .summary-card.warning {{
            background: linear-gradient(135deg, #ff9800, #f57c00);
        }}
        .summary-card.info {{
            background: linear-gradient(135deg, #4CAF50, #388e3c);
        }}
        .summary-card h2 {{
            margin: 0;
            font-size: 2.5em;
        }}
        .summary-card p {{
            margin: 5px 0 0 0;
            font-size: 1.1em;
        }}
        .section {{
            margin: 30px 0;
        }}
        .section h2 {{
            color: #333;
            padding: 10px;
            border-left: 5px solid;
            margin-bottom: 20px;
        }}
        .section.critical h2 {{
            border-color: #f44336;
            background-color: #ffebee;
        }}
        .section.warning h2 {{
            border-color: #ff9800;
            background-color: #fff3e0;
        }}
        .section.info h2 {{
            border-color: #4CAF50;
            background-color: #e8f5e9;
        }}
        .issue-card {{
            background: #fafafa;
            border-left: 4px solid;
            padding: 15px;
            margin: 15px 0;
            border-radius: 4px;
        }}
        .issue-card.critical {{
            border-color: #f44336;
        }}
        .issue-card.warning {{
            border-color: #ff9800;
        }}
        .issue-card.info {{
            border-color: #4CAF50;
        }}
        .issue-title {{
            font-size: 1.2em;
            font-weight: bold;
            margin-bottom: 8px;
            color: #333;
        }}
        .issue-category {{
            display: inline-block;
            padding: 3px 10px;
            border-radius: 12px;
            font-size: 0.85em;
            background: #e0e0e0;
            color: #555;
            margin-right: 10px;
        }}
        .issue-description {{
            color: #666;
            margin: 8px 0;
            line-height: 1.6;
        }}
        .issue-recommendation {{
            background: #e8f5e9;
            padding: 10px;
            border-radius: 4px;
            margin-top: 10px;
            border-left: 3px solid #4CAF50;
        }}
        .issue-recommendation strong {{
            color: #2e7d32;
        }}
        .system-info {{
            background: #f5f5f5;
            padding: 15px;
            border-radius: 4px;
            margin: 20px 0;
        }}
        .system-info table {{
            width: 100%;
            border-collapse: collapse;
        }}
        .system-info td {{
            padding: 8px;
            border-bottom: 1px solid #ddd;
        }}
        .system-info td:first-child {{
            font-weight: bold;
            width: 200px;
        }}
        .timestamp {{
            color: #999;
            font-size: 0.9em;
            text-align: right;
            margin-top: 30px;
            padding-top: 20px;
            border-top: 1px solid #eee;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ 로컬 보안 스캔 리포트</h1>
        
        <div class="summary">
            <div class="summary-card critical">
                <h2>{self.critical_count}</h2>
                <p>치명적 문제</p>
            </div>
            <div class="summary-card warning">
                <h2>{self.warning_count}</h2>
                <p>경고</p>
            </div>
            <div class="summary-card info">
                <h2>{self.info_count}</h2>
                <p>정보</p>
            </div>
        </div>
        
        <div class="system-info">
            <h3>시스템 정보</h3>
            <table>
"""
        
        for key, value in self.results['system_info'].items():
            html_content += f"                <tr><td>{key}:</td><td>{value}</td></tr>\n"
        
        html_content += """            </table>
        </div>
"""
        
        # 치명적 문제
        if self.results['issues']:
            html_content += f"""
        <div class="section critical">
            <h2>🔴 치명적 문제 ({self.critical_count}개)</h2>
"""
            for i, issue in enumerate(self.results['issues'], 1):
                html_content += f"""
            <div class="issue-card critical">
                <div class="issue-title">
                    <span class="issue-category">{issue['category']}</span>
                    {i}. {issue['title']}
                </div>
                <div class="issue-description">{issue['description']}</div>
"""
                if issue.get('recommendation'):
                    html_content += f"""
                <div class="issue-recommendation">
                    <strong>권장사항:</strong> {issue['recommendation']}
                </div>
"""
                html_content += "            </div>\n"
            html_content += "        </div>\n"
        
        # 경고
        if self.results['warnings']:
            html_content += f"""
        <div class="section warning">
            <h2>🟡 경고 ({self.warning_count}개)</h2>
"""
            for i, issue in enumerate(self.results['warnings'], 1):
                html_content += f"""
            <div class="issue-card warning">
                <div class="issue-title">
                    <span class="issue-category">{issue['category']}</span>
                    {i}. {issue['title']}
                </div>
                <div class="issue-description">{issue['description']}</div>
"""
                if issue.get('recommendation'):
                    html_content += f"""
                <div class="issue-recommendation">
                    <strong>권장사항:</strong> {issue['recommendation']}
                </div>
"""
                html_content += "            </div>\n"
            html_content += "        </div>\n"
        
        # 정보
        if self.results['info']:
            html_content += f"""
        <div class="section info">
            <h2>🟢 정보 ({self.info_count}개)</h2>
"""
            for i, issue in enumerate(self.results['info'], 1):
                html_content += f"""
            <div class="issue-card info">
                <div class="issue-title">
                    <span class="issue-category">{issue['category']}</span>
                    {i}. {issue['title']}
                </div>
                <div class="issue-description">{issue['description']}</div>
"""
                if issue.get('recommendation'):
                    html_content += f"""
                <div class="issue-recommendation">
                    <strong>권장사항:</strong> {issue['recommendation']}
                </div>
"""
                html_content += "            </div>\n"
            html_content += "        </div>\n"
        
        # 로그 분석 결과
        log_analysis = self.results.get('log_analysis', {})
        if log_analysis and (log_analysis.get('failed_logins') or log_analysis.get('security_events') or log_analysis.get('system_errors')):
            html_content += """
        <div class="section info">
            <h2>📋 로그 분석 결과</h2>
"""
            # 실패한 로그인 시도
            if log_analysis.get('failed_logins'):
                html_content += f"""
            <h3>실패한 로그인 시도 ({len(log_analysis['failed_logins'])}건)</h3>
            <div style="background: #fff3e0; padding: 15px; border-radius: 4px; margin: 10px 0;">
                <table style="width: 100%; border-collapse: collapse;">
                    <thead>
                        <tr style="background: #ff9800; color: white;">
                            <th style="padding: 8px; text-align: left;">시간</th>
                            <th style="padding: 8px; text-align: left;">이벤트</th>
                        </tr>
                    </thead>
                    <tbody>
"""
                for login in log_analysis['failed_logins'][:10]:
                    html_content += f"""
                        <tr style="border-bottom: 1px solid #ddd;">
                            <td style="padding: 8px;">{login.get('time', 'Unknown')}</td>
                            <td style="padding: 8px; font-size: 0.9em;">{login.get('message', '')[:200]}</td>
                        </tr>
"""
                html_content += """
                    </tbody>
                </table>
            </div>
"""
            
            # 보안 이벤트
            if log_analysis.get('security_events'):
                html_content += f"""
            <h3>보안 이벤트 ({len(log_analysis['security_events'])}건)</h3>
            <div style="background: #fff3e0; padding: 15px; border-radius: 4px; margin: 10px 0;">
                <table style="width: 100%; border-collapse: collapse;">
                    <thead>
                        <tr style="background: #ff9800; color: white;">
                            <th style="padding: 8px; text-align: left;">시간</th>
                            <th style="padding: 8px; text-align: left;">이벤트 ID</th>
                            <th style="padding: 8px; text-align: left;">내용</th>
                        </tr>
                    </thead>
                    <tbody>
"""
                for event in log_analysis['security_events'][:10]:
                    html_content += f"""
                        <tr style="border-bottom: 1px solid #ddd;">
                            <td style="padding: 8px;">{event.get('time', 'Unknown')}</td>
                            <td style="padding: 8px;">{event.get('event_id', 'Unknown')}</td>
                            <td style="padding: 8px; font-size: 0.9em;">{event.get('message', '')[:150]}</td>
                        </tr>
"""
                html_content += """
                    </tbody>
                </table>
            </div>
"""
            
            # 시스템 오류
            if log_analysis.get('system_errors'):
                html_content += f"""
            <h3>시스템 오류/경고 ({len(log_analysis['system_errors'])}건)</h3>
            <div style="background: #ffebee; padding: 15px; border-radius: 4px; margin: 10px 0;">
                <table style="width: 100%; border-collapse: collapse;">
                    <thead>
                        <tr style="background: #f44336; color: white;">
                            <th style="padding: 8px; text-align: left;">시간</th>
                            <th style="padding: 8px; text-align: left;">레벨</th>
                            <th style="padding: 8px; text-align: left;">이벤트 ID</th>
                            <th style="padding: 8px; text-align: left;">내용</th>
                        </tr>
                    </thead>
                    <tbody>
"""
                for error in log_analysis['system_errors'][:20]:
                    level_color = '#f44336' if error.get('level') == 'Error' else '#ff9800'
                    html_content += f"""
                        <tr style="border-bottom: 1px solid #ddd;">
                            <td style="padding: 8px;">{error.get('time', 'Unknown')}</td>
                            <td style="padding: 8px;"><span style="color: {level_color}; font-weight: bold;">{error.get('level', 'Unknown')}</span></td>
                            <td style="padding: 8px;">{error.get('event_id', 'Unknown')}</td>
                            <td style="padding: 8px; font-size: 0.9em;">{error.get('message', '')[:200]}</td>
                        </tr>
"""
                html_content += """
                    </tbody>
                </table>
            </div>
"""
            html_content += "        </div>\n"
        
        html_content += f"""
        <div class="timestamp">
            스캔 시간: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
        </div>
    </div>
</body>
</html>
"""
        return html_content

    def generate_report(self, output_format='console'):
        """
        스캔 결과를 다양한 형식으로 리포트 생성
        
        콘솔, JSON, HTML 형식으로 리포트를 생성하고 출력합니다.
        output_format에 따라 적절한 형식으로 리포트를 생성하고 저장합니다.
        
        Args:
            output_format (str, optional): 출력 형식. 다음 중 하나:
                - 'console': 콘솔에만 출력 (기본값)
                - 'json': JSON 파일로 저장
                - 'html': HTML 파일로 저장
                - 'both': JSON과 HTML 모두 저장
                기본값은 'console'입니다.
        
        Returns:
            None
        
        Output Files:
            - security_report_YYYYMMDD_HHMMSS.json: JSON 형식 리포트
            - security_report_YYYYMMDD_HHMMSS.html: HTML 형식 리포트
        
        Note:
            - 콘솔 출력은 Colorama를 사용하여 색상으로 구분됩니다
            - JSON 리포트는 프로그래밍 방식으로 분석 가능합니다
            - HTML 리포트는 브라우저에서 열어볼 수 있습니다
        """
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"{Fore.CYAN}보안 스캔 결과 리포트")
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}\n")
        
        # 요약
        print(f"{Fore.RED}🔴 치명적 문제: {self.critical_count}개{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}🟡 경고: {self.warning_count}개{Style.RESET_ALL}")
        print(f"{Fore.GREEN}🟢 정보: {self.info_count}개{Style.RESET_ALL}\n")
        
        # 치명적 문제
        if self.results['issues']:
            print(f"{Fore.RED}{'='*60}")
            print(f"{Fore.RED}치명적 문제 (CRITICAL){Style.RESET_ALL}")
            print(f"{Fore.RED}{'='*60}{Style.RESET_ALL}")
            for i, issue in enumerate(self.results['issues'], 1):
                print(f"\n{i}. [{issue['category']}] {issue['title']}")
                print(f"   설명: {issue['description']}")
                if issue.get('recommendation'):
                    print(f"   권장사항: {Fore.GREEN}{issue['recommendation']}{Style.RESET_ALL}")
        
        # 경고
        if self.results['warnings']:
            print(f"\n{Fore.YELLOW}{'='*60}")
            print(f"{Fore.YELLOW}경고 (WARNING){Style.RESET_ALL}")
            print(f"{Fore.YELLOW}{'='*60}{Style.RESET_ALL}")
            for i, issue in enumerate(self.results['warnings'], 1):
                print(f"\n{i}. [{issue['category']}] {issue['title']}")
                print(f"   설명: {issue['description']}")
                if issue.get('recommendation'):
                    print(f"   권장사항: {Fore.GREEN}{issue['recommendation']}{Style.RESET_ALL}")
        
        # 정보
        if self.results['info'] and self.verbose:
            print(f"\n{Fore.GREEN}{'='*60}")
            print(f"{Fore.GREEN}정보 (INFO){Style.RESET_ALL}")
            print(f"{Fore.GREEN}{'='*60}{Style.RESET_ALL}")
            for i, issue in enumerate(self.results['info'], 1):
                print(f"\n{i}. [{issue['category']}] {issue['title']}")
                print(f"   설명: {issue['description']}")
        
        # 파일 저장
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        if output_format in ['json', 'both']:
            json_file = f"security_report_{timestamp}.json"
            with open(json_file, 'w', encoding='utf-8') as f:
                json.dump(self.results, f, ensure_ascii=False, indent=2)
            print(f"\n{Fore.CYAN}JSON 리포트 저장됨: {json_file}{Style.RESET_ALL}")
        
        if output_format in ['html', 'both']:
            html_file = f"security_report_{timestamp}.html"
            html_content = self.generate_html_report()
            with open(html_file, 'w', encoding='utf-8') as f:
                f.write(html_content)
            print(f"{Fore.CYAN}HTML 리포트 저장됨: {html_file}{Style.RESET_ALL}")

    def run_scan(self):
        """
        모든 보안 검사 항목을 순차적으로 실행하는 메인 메서드
        
        보안 스캐너의 모든 검사 기능을 체계적으로 실행합니다.
        각 검사 항목은 순차적으로 실행되며, 진행 상황이 콘솔에 표시됩니다.
        
        실행 순서:
        1. 관리자 권한 확인
        2. 시스템 정보 수집
        3. Windows 업데이트 상태 확인
        4. 방화벽 상태 확인
        5. 열린 포트 확인
        6. 환경 변수 검사
        7. 파일 권한 검사
        8. 실행 중인 프로세스 검사
        9. 패스워드 정책 확인
        10. 로그 파일 분석
        
        Returns:
            None
        
        Note:
            - 각 검사 항목은 독립적으로 실행되며, 하나가 실패해도 다음 항목은 계속 실행됩니다
            - 검사 중 발생한 모든 이슈는 results 딕셔너리에 저장됩니다
            - 스캔이 완료되면 generate_report()를 호출하여 리포트를 생성해야 합니다
        """
        print(f"{Fore.GREEN}{'='*60}")
        print(f"{Fore.GREEN}로컬 보안 스캐너 시작")
        print(f"{Fore.GREEN}스캔 시간: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{Fore.GREEN}{'='*60}{Style.RESET_ALL}\n")
        
        self.check_admin_privileges()
        self.check_system_info()
        self.check_windows_updates()
        self.check_firewall()
        self.check_open_ports()
        self.check_environment_variables()
        self.check_file_permissions()
        self.check_running_processes()
        self.check_password_policy()
        self.check_log_files()
        
        print(f"\n{Fore.GREEN}스캔 완료!{Style.RESET_ALL}\n")


def main():
    """
    보안 스캐너의 메인 진입점
    
    커맨드 라인 인수를 파싱하고 SecurityScanner 인스턴스를 생성하여
    전체 보안 스캔을 실행하고 리포트를 생성합니다.
    
    Command Line Arguments:
        -v, --verbose: 상세한 정보를 출력합니다
        -o, --output: 출력 형식을 지정합니다 (console, json, html, both)
    
    Example:
        >>> python security_scanner.py
        >>> python security_scanner.py --verbose
        >>> python security_scanner.py --output html
        >>> python security_scanner.py -v -o both
    
    Returns:
        None
    """
    parser = argparse.ArgumentParser(
        description='로컬 보안 스캐너 - 컴퓨터 보안 취약점 진단 도구',
        epilog='예제: python security_scanner.py --verbose --output both'
    )
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='상세한 정보를 출력합니다. 모든 검사 항목의 상세 내용을 표시합니다.'
    )
    parser.add_argument(
        '-o', '--output',
        choices=['console', 'json', 'html', 'both'],
        default='both',
        help='출력 형식을 지정합니다. console: 콘솔만, json: JSON 파일, html: HTML 파일, both: JSON+HTML (기본값: both)'
    )
    
    args = parser.parse_args()
    
    scanner = SecurityScanner(verbose=args.verbose)
    scanner.run_scan()
    scanner.generate_report(output_format=args.output)


if __name__ == '__main__':
    main()
