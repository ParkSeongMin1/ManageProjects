"""
보안 교육 게임 (Security Awareness Game)

게임을 통해 보안 지식을 학습하고 경각심을 높이는 인터랙티브 교육 프로그램입니다.
퀴즈, 시나리오, 실제 사례 등을 통해 보안에 대한 이해를 높일 수 있습니다.

작성자: Security Education Team
라이선스: MIT
"""

import random
import sys
import json
import os
from datetime import datetime
from pathlib import Path

try:
    from colorama import init, Fore, Style, Back
    import colorama
except ImportError:
    print("colorama 패키지가 필요합니다. 설치 중...")
    print("pip install colorama 를 실행하세요.")
    sys.exit(1)

# Colorama 초기화
init(autoreset=True)

class SecurityGame:
    """
    보안 교육 게임 메인 클래스
    
    이 클래스는 보안 교육을 위한 게임 기능을 제공합니다.
    퀴즈, 시나리오 기반 문제, 점수 시스템 등을 포함합니다.
    
    Attributes:
        score (int): 현재 점수
        level (int): 현재 레벨
        total_questions (int): 총 질문 수
        correct_answers (int): 정답 개수
        streak (int): 연속 정답 횟수
        questions (list): 질문 데이터베이스
        player_name (str): 플레이어 이름
    """
    
    def __init__(self):
        """
        SecurityGame 인스턴스 초기화
        
        게임 시작 시 플레이어의 점수, 레벨, 진행 상황 등을 초기화합니다.
        """
        self.score = 0
        self.level = 1
        self.total_questions = 0
        self.correct_answers = 0
        self.streak = 0
        self.max_streak = 0
        self.questions = self._load_questions()
        self.player_name = ""
        self.history = []
    
    def _load_questions(self):
        """
        게임에서 사용할 질문 데이터베이스를 생성
        
        실제 보안 사례와 시나리오를 바탕으로 한 질문들을 포함합니다.
        각 질문은 문제, 선택지, 정답, 설명, 난이도를 포함합니다.
        
        Returns:
            list: 질문 딕셔너리의 리스트
        """
        return [
            # 기본 보안 지식
            {
                'question': '강력한 패스워드를 만드는 가장 좋은 방법은?',
                'options': [
                    'A) 개인정보를 포함한 간단한 단어 사용',
                    'B) 최소 12자 이상, 대소문자+숫자+특수문자 조합',
                    'C) 여러 사이트에서 같은 패스워드 재사용',
                    'D) 브라우저에 자동 저장하기'
                ],
                'correct': 'B',
                'explanation': '강력한 패스워드는 최소 12자 이상이며, 대소문자, 숫자, 특수문자를 모두 포함해야 합니다. 개인정보나 사전 단어는 피해야 합니다.',
                'difficulty': 1,
                'category': '패스워드 보안'
            },
            {
                'question': '이메일에서 의심스러운 링크를 받았을 때 가장 안전한 행동은?',
                'options': [
                    'A) 바로 클릭해서 확인하기',
                    'B) 링크 위에 마우스를 올려 실제 URL 확인하기',
                    'C) 보낸 사람이 아는 사람이면 클릭하기',
                    'D) 다운로드해서 바이러스 검사하기'
                ],
                'correct': 'B',
                'explanation': '링크 위에 마우스를 올리면 실제 목적지 URL을 확인할 수 있습니다. 의심스러운 URL은 클릭하지 말고, 확인이 필요하면 공식 웹사이트에서 직접 접속하세요.',
                'difficulty': 1,
                'category': '피싱 방어'
            },
            {
                'question': '공용 Wi-Fi를 사용할 때 가장 중요한 보안 조치는?',
                'options': [
                    'A) 암호화되지 않은 Wi-Fi 사용',
                    'B) VPN 사용 또는 중요 작업 피하기',
                    'C) 모든 사이트에서 로그인 가능',
                    'D) Wi-Fi 비밀번호만 입력하면 안전'
                ],
                'correct': 'B',
                'explanation': '공용 Wi-Fi는 보안 위험이 큽니다. VPN을 사용하거나, 최소한 금융 거래나 개인정보 입력은 피해야 합니다. 공용 Wi-Fi에서는 누군가가 트래픽을 감시할 수 있습니다.',
                'difficulty': 2,
                'category': '네트워크 보안'
            },
            {
                'question': '랜섬웨어 공격을 받았을 때 해야 할 일은?',
                'options': [
                    'A) 요구하는 금액을 지불하기',
                    'B) 즉시 네트워크 연결 차단, 백업에서 복구 시도',
                    'C) 파일을 열어서 확인하기',
                    'D) 다시 시작하면 해결될 것이라 생각하기'
                ],
                'correct': 'B',
                'explanation': '랜섬웨어 공격 시 즉시 네트워크 연결을 차단하여 확산을 막고, 백업에서 복구를 시도해야 합니다. 금액을 지불해도 파일이 복구된다는 보장이 없습니다.',
                'difficulty': 3,
                'category': '악성코드 방어'
            },
            {
                'question': '2단계 인증(2FA)을 사용하는 이유는?',
                'options': [
                    'A) 패스워드를 기억할 필요가 없어서',
                    'B) 패스워드가 유출되어도 추가 보안 계층 제공',
                    'C) 로그인 속도가 빨라져서',
                    'D) 비용이 저렴해서'
                ],
                'correct': 'B',
                'explanation': '2단계 인증은 패스워드 외에 추가 인증 수단(휴대폰 SMS, 앱 등)을 요구하여, 패스워드가 유출되어도 계정을 보호할 수 있습니다.',
                'difficulty': 2,
                'category': '인증 보안'
            },
            {
                'question': '소셜 엔지니어링 공격은 무엇인가?',
                'options': [
                    'A) 기술적 취약점을 이용한 공격',
                    'B) 사람의 심리적 약점을 이용한 공격',
                    'C) 물리적 침입 공격',
                    'D) 네트워크 장비를 이용한 공격'
                ],
                'correct': 'B',
                'explanation': '소셜 엔지니어링은 기술보다는 사람의 신뢰, 호기심, 두려움 등을 이용한 공격입니다. 예: 가짜 고객센터 전화, 우편물 위조 등',
                'difficulty': 2,
                'category': '소셜 엔지니어링'
            },
            {
                'question': 'USB 드라이브를 길에서 주웠을 때 가장 안전한 행동은?',
                'options': [
                    'A) 바로 컴퓨터에 연결해서 확인하기',
                    'B) 보안이 강화된 격리된 시스템에서만 확인',
                    'C) 포맷하고 사용하기',
                    'D) 주인을 찾아서 반납하기'
                ],
                'correct': 'B',
                'explanation': '알 수 없는 USB는 악성코드가 포함되어 있을 수 있습니다. 가능하면 사용하지 않거나, 격리된 시스템에서만 확인하세요. USB 킬 스위치는 컴퓨터에 연결만 해도 감염될 수 있습니다.',
                'difficulty': 3,
                'category': '물리적 보안'
            },
            {
                'question': '패스워드 관리자 사용의 장점은?',
                'options': [
                    'A) 모든 패스워드를 하나의 앱에 저장하므로 위험',
                    'B) 강력한 고유 패스워드 생성 및 안전한 저장 가능',
                    'C) 패스워드를 기억할 필요가 없어서 편리',
                    'D) 무료 서비스가 많아서 경제적'
                ],
                'correct': 'B',
                'explanation': '패스워드 관리자는 강력한 고유 패스워드를 생성하고 암호화하여 저장합니다. 마스터 패스워드 하나만 기억하면 되며, 각 사이트마다 다른 패스워드를 사용할 수 있습니다.',
                'difficulty': 2,
                'category': '패스워드 보안'
            },
            {
                'question': '스팸 이메일을 구분하는 가장 좋은 방법은?',
                'options': [
                    'A) 제목이 매력적이면 열기',
                    'B) 문법 오류, 긴급성 강조, 의심스러운 발신자 확인',
                    'C) 첨부파일이 있으면 열기',
                    'D) 발신자가 회사명을 사용하면 신뢰하기'
                ],
                'correct': 'B',
                'explanation': '스팸/피싱 이메일은 문법 오류, 긴급성 강조, 의심스러운 발신 주소, 요청하는 행동(즉시 클릭, 정보 제공 등) 등의 특징이 있습니다.',
                'difficulty': 1,
                'category': '이메일 보안'
            },
            {
                'question': '데이터 백업의 3-2-1 원칙은?',
                'options': [
                    'A) 3일마다, 2개 장소에, 1번 복사',
                    'B) 최소 3개 복사본, 2가지 미디어 타입, 1개는 오프사이트',
                    'C) 3주마다, 2번 확인, 1번 삭제',
                    'D) 3GB 이상, 2시간 이내, 1개 파일'
                ],
                'correct': 'B',
                'explanation': '3-2-1 백업 원칙: 데이터의 3개 복사본, 2가지 다른 미디어 타입 사용, 1개는 오프사이트(다른 위치)에 저장. 이를 통해 데이터 손실을 최소화합니다.',
                'difficulty': 3,
                'category': '데이터 보호'
            },
            {
                'question': '공개 Wi-Fi에서 HTTPS 웹사이트에 접속하는 것은 안전한가?',
                'options': [
                    'A) 완전히 안전하다',
                    'B) 부분적으로 안전 - HTTPS는 도청을 막지만 다른 위험 존재',
                    'C) 위험하다',
                    'D) 속도만 느려질 뿐 문제없다'
                ],
                'correct': 'B',
                'explanation': 'HTTPS는 데이터 암호화를 제공하지만, 공용 Wi-Fi에서는 여전히 DNS 스푸핑, 악성 액세스 포인트 등 다른 위험이 있습니다. VPN 사용을 권장합니다.',
                'difficulty': 3,
                'category': '네트워크 보안'
            },
            {
                'question': 'SQL 인젝션 공격을 방지하는 가장 좋은 방법은?',
                'options': [
                    'A) 사용자 입력을 직접 SQL 쿼리에 포함',
                    'B) 파라미터화된 쿼리(Prepared Statement) 사용',
                    'C) 사용자 입력을 차단하기',
                    'D) SQL 서버를 숨기기'
                ],
                'correct': 'B',
                'explanation': '파라미터화된 쿼리(Prepared Statement)는 사용자 입력을 데이터로만 처리하여 SQL 코드로 실행되지 않도록 합니다. 이는 SQL 인젝션을 방지하는 표준 방법입니다.',
                'difficulty': 3,
                'category': '웹 보안'
            },
            {
                'question': '비즈니스 이메일 위조(BEC) 공격의 특징은?',
                'options': [
                    'A) 기술적 취약점을 이용',
                    'B) 고위 경영진을 사칭하여 긴급 자금 이체 요청',
                    'C) 물리적 침입',
                    'D) 네트워크 공격'
                ],
                'correct': 'B',
                'explanation': 'BEC 공격은 CEO나 임원진을 사칭하여 긴급한 자금 이체를 요청하는 공격입니다. 기술보다는 심리적 압박과 신뢰를 이용합니다.',
                'difficulty': 3,
                'category': '소셜 엔지니어링'
            },
            {
                'question': '제로데이(Zero-day) 취약점이란?',
                'options': [
                    'A) 아직 발견되지 않은 취약점',
                    'B) 개발자가 알지만 아직 패치하지 않은 취약점',
                    'C) 공개되지 않았지만 악용 가능한 새로운 취약점',
                    'D) 이미 수정된 취약점'
                ],
                'correct': 'C',
                'explanation': '제로데이 취약점은 소프트웨어 제조사가 아직 인지하지 못했거나 패치하지 않은 새로운 취약점입니다. 악성 행위자들이 이를 이용하여 공격할 수 있습니다.',
                'difficulty': 3,
                'category': '취약점 관리'
            },
            {
                'question': '멀웨어(Malware)와 랜섬웨어(Ransomware)의 차이는?',
                'options': [
                    'A) 랜섬웨어는 멀웨어의 일종이며 파일을 암호화하여 금전 요구',
                    'B) 차이가 없다',
                    'C) 멀웨어가 더 위험하다',
                    'D) 랜섬웨어는 존재하지 않는다'
                ],
                'correct': 'A',
                'explanation': '랜섬웨어는 멀웨어의 한 종류로, 파일을 암호화하고 복구를 위해 금전을 요구합니다. WannaCry, Locky 등이 유명한 사례입니다.',
                'difficulty': 2,
                'category': '악성코드 방어'
            }
        ]
    
    def display_welcome(self):
        """
        게임 시작 화면을 표시
        
        환영 메시지와 게임 설명을 출력합니다.
        """
        print(f"\n{Fore.CYAN}{Style.BRIGHT}{'='*70}")
        print(f"{Fore.CYAN}{Style.BRIGHT}🛡️  보안 교육 게임에 오신 것을 환영합니다! 🛡️")
        print(f"{Fore.CYAN}{Style.BRIGHT}{'='*70}{Style.RESET_ALL}\n")
        print(f"{Fore.YELLOW}이 게임은 보안에 대한 지식과 경각심을 높이기 위한 교육 도구입니다.")
        print(f"다양한 보안 시나리오와 질문을 통해 학습할 수 있습니다.\n{Style.RESET_ALL}")
        print(f"{Fore.GREEN}📚 게임 구성:")
        print(f"  • 보안 관련 퀴즈 질문")
        print(f"  • 실제 시나리오 기반 문제")
        print(f"  • 점수 및 레벨 시스템")
        print(f"  • 상세한 설명 제공\n{Style.RESET_ALL}")
    
    def get_player_name(self):
        """
        플레이어 이름 입력 받기
        
        Returns:
            str: 플레이어가 입력한 이름
        """
        while True:
            name = input(f"{Fore.CYAN}플레이어 이름을 입력하세요: {Style.RESET_ALL}").strip()
            if name:
                self.player_name = name
                return name
            print(f"{Fore.RED}이름을 입력해주세요!{Style.RESET_ALL}")
    
    def display_question(self, question_data):
        """
        질문을 화면에 표시
        
        Args:
            question_data (dict): 표시할 질문 딕셔너리
        """
        print(f"\n{Fore.MAGENTA}{Style.BRIGHT}{'='*70}")
        print(f"{Fore.MAGENTA}📋 {question_data['category']} (레벨 {question_data['difficulty']})")
        print(f"{Fore.MAGENTA}{'='*70}{Style.RESET_ALL}\n")
        print(f"{Fore.WHITE}{Style.BRIGHT}질문: {question_data['question']}{Style.RESET_ALL}\n")
        for option in question_data['options']:
            print(f"  {option}")
        print()
    
    def get_answer(self):
        """
        사용자로부터 답안 입력 받기
        
        Returns:
            str: 사용자가 입력한 답안 (A, B, C, D 중 하나)
        """
        while True:
            answer = input(f"{Fore.CYAN}답을 선택하세요 (A/B/C/D): {Style.RESET_ALL}").strip().upper()
            if answer in ['A', 'B', 'C', 'D']:
                return answer
            print(f"{Fore.RED}올바른 답을 선택해주세요 (A, B, C, 또는 D){Style.RESET_ALL}")
    
    def check_answer(self, question_data, user_answer):
        """
        사용자의 답안을 확인하고 피드백 제공
        
        Args:
            question_data (dict): 질문 데이터
            user_answer (str): 사용자가 입력한 답안
        
        Returns:
            bool: 정답이면 True, 오답이면 False
        """
        is_correct = user_answer == question_data['correct']
        
        if is_correct:
            self.score += question_data['difficulty'] * 10
            self.correct_answers += 1
            self.streak += 1
            if self.streak > self.max_streak:
                self.max_streak = self.streak
            
            print(f"\n{Fore.GREEN}{Style.BRIGHT}✅ 정답입니다!{Style.RESET_ALL}")
            print(f"{Fore.GREEN}점수: +{question_data['difficulty'] * 10}점")
            if self.streak > 1:
                print(f"{Fore.GREEN}🔥 연속 정답: {self.streak}회!{Style.RESET_ALL}")
        else:
            self.streak = 0
            print(f"\n{Fore.RED}{Style.BRIGHT}❌ 오답입니다.{Style.RESET_ALL}")
            print(f"{Fore.YELLOW}정답은 {question_data['correct']}번입니다.{Style.RESET_ALL}")
        
        print(f"\n{Fore.CYAN}{'─'*70}")
        print(f"{Fore.CYAN}💡 설명:{Style.RESET_ALL}")
        print(f"{Fore.WHITE}{question_data['explanation']}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─'*70}\n")
        
        return is_correct
    
    def update_level(self):
        """
        레벨 업데이트
        
        정답률에 따라 레벨을 조정합니다.
        """
        if self.total_questions > 0:
            accuracy = (self.correct_answers / self.total_questions) * 100
            new_level = min(int(accuracy / 20) + 1, 5)  # 최대 레벨 5
            if new_level > self.level:
                self.level = new_level
                print(f"\n{Fore.YELLOW}{Style.BRIGHT}{'🎉'*20}")
                print(f"{Fore.YELLOW}레벨 업! 레벨 {self.level} 달성! 🎉{Style.RESET_ALL}")
                print(f"{Fore.YELLOW}{'🎉'*20}\n")
    
    def display_score(self):
        """
        현재 점수와 진행 상황 표시
        """
        print(f"\n{Fore.CYAN}{'='*70}")
        print(f"{Fore.CYAN}📊 현재 상태{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*70}")
        print(f"  플레이어: {Fore.GREEN}{self.player_name}{Style.RESET_ALL}")
        print(f"  점수: {Fore.YELLOW}{self.score}점{Style.RESET_ALL}")
        print(f"  레벨: {Fore.MAGENTA}{self.level}{Style.RESET_ALL}")
        print(f"  정답률: {Fore.GREEN}{self.correct_answers}/{self.total_questions} ({(self.correct_answers/self.total_questions*100) if self.total_questions > 0 else 0:.1f}%){Style.RESET_ALL}")
        print(f"  최대 연속 정답: {Fore.GREEN}{self.max_streak}회{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*70}\n")
    
    def save_score(self):
        """
        게임 결과를 파일로 저장
        
        JSON 형식으로 점수 이력을 저장합니다.
        """
        score_data = {
            'player_name': self.player_name,
            'score': self.score,
            'level': self.level,
            'total_questions': self.total_questions,
            'correct_answers': self.correct_answers,
            'accuracy': (self.correct_answers / self.total_questions * 100) if self.total_questions > 0 else 0,
            'max_streak': self.max_streak,
            'date': datetime.now().isoformat()
        }
        
        # 점수 히스토리 파일 경로
        score_file = Path('game_scores.json')
        scores = []
        
        if score_file.exists():
            try:
                with open(score_file, 'r', encoding='utf-8') as f:
                    scores = json.load(f)
            except:
                scores = []
        
        scores.append(score_data)
        
        try:
            with open(score_file, 'w', encoding='utf-8') as f:
                json.dump(scores, f, ensure_ascii=False, indent=2)
            print(f"{Fore.GREEN}점수가 저장되었습니다: {score_file}{Style.RESET_ALL}")
        except Exception as e:
            print(f"{Fore.RED}점수 저장 중 오류: {e}{Style.RESET_ALL}")
    
    def display_leaderboard(self):
        """
        리더보드 표시
        
        저장된 점수 이력에서 최고 점수들을 표시합니다.
        """
        score_file = Path('game_scores.json')
        if not score_file.exists():
            print(f"{Fore.YELLOW}아직 저장된 점수가 없습니다.{Style.RESET_ALL}")
            return
        
        try:
            with open(score_file, 'r', encoding='utf-8') as f:
                scores = json.load(f)
            
            if not scores:
                print(f"{Fore.YELLOW}아직 저장된 점수가 없습니다.{Style.RESET_ALL}")
                return
            
            # 점수 순으로 정렬
            scores.sort(key=lambda x: x.get('score', 0), reverse=True)
            
            print(f"\n{Fore.CYAN}{Style.BRIGHT}{'='*70}")
            print(f"{Fore.CYAN}🏆 리더보드 (Top 10){Style.RESET_ALL}")
            print(f"{Fore.CYAN}{'='*70}{Style.RESET_ALL}\n")
            
            for i, score_data in enumerate(scores[:10], 1):
                medal = "🥇" if i == 1 else "🥈" if i == 2 else "🥉" if i == 3 else f"{i}."
                print(f"{medal} {score_data.get('player_name', 'Unknown')}")
                print(f"   점수: {Fore.YELLOW}{score_data.get('score', 0)}점{Style.RESET_ALL} | "
                      f"정답률: {Fore.GREEN}{score_data.get('accuracy', 0):.1f}%{Style.RESET_ALL} | "
                      f"레벨: {Fore.MAGENTA}{score_data.get('level', 1)}{Style.RESET_ALL}")
                print(f"   날짜: {score_data.get('date', 'Unknown')[:10]}\n")
        
        except Exception as e:
            print(f"{Fore.RED}리더보드를 불러오는 중 오류: {e}{Style.RESET_ALL}")
    
    def play_game(self, num_questions=10):
        """
        게임 메인 로직 실행
        
        Args:
            num_questions (int, optional): 풀 문제 개수. 기본값은 10개입니다.
        """
        self.display_welcome()
        self.get_player_name()
        
        # 질문 섞기
        questions = random.sample(self.questions, min(num_questions, len(self.questions)))
        
        print(f"\n{Fore.GREEN}게임을 시작합니다! 총 {len(questions)}개의 질문이 출제됩니다.\n{Style.RESET_ALL}")
        input(f"{Fore.CYAN}계속하려면 Enter를 누르세요...{Style.RESET_ALL}")
        
        for i, question in enumerate(questions, 1):
            self.total_questions += 1
            print(f"\n{Fore.CYAN}[질문 {i}/{len(questions)}]{Style.RESET_ALL}")
            self.display_question(question)
            user_answer = self.get_answer()
            self.check_answer(question, user_answer)
            self.update_level()
            self.display_score()
            
            if i < len(questions):
                input(f"{Fore.CYAN}다음 질문으로 이동하려면 Enter를 누르세요...{Style.RESET_ALL}")
        
        # 게임 종료
        print(f"\n{Fore.GREEN}{Style.BRIGHT}{'='*70}")
        print(f"{Fore.GREEN}🎉 게임 완료! 🎉")
        print(f"{Fore.GREEN}{'='*70}{Style.RESET_ALL}\n")
        
        final_accuracy = (self.correct_answers / self.total_questions * 100) if self.total_questions > 0 else 0
        
        print(f"{Fore.CYAN}최종 결과:{Style.RESET_ALL}")
        print(f"  플레이어: {Fore.GREEN}{self.player_name}{Style.RESET_ALL}")
        print(f"  최종 점수: {Fore.YELLOW}{self.score}점{Style.RESET_ALL}")
        print(f"  최종 레벨: {Fore.MAGENTA}{self.level}{Style.RESET_ALL}")
        print(f"  정답률: {Fore.GREEN}{self.correct_answers}/{self.total_questions} ({final_accuracy:.1f}%){Style.RESET_ALL}")
        print(f"  최대 연속 정답: {Fore.GREEN}{self.max_streak}회{Style.RESET_ALL}\n")
        
        # 평가 메시지
        if final_accuracy >= 90:
            print(f"{Fore.GREEN}{Style.BRIGHT}🌟 훌륭합니다! 보안 전문가 수준입니다! 🌟{Style.RESET_ALL}\n")
        elif final_accuracy >= 70:
            print(f"{Fore.GREEN}👍 좋습니다! 보안에 대해 잘 알고 계십니다!{Style.RESET_ALL}\n")
        elif final_accuracy >= 50:
            print(f"{Fore.YELLOW}📚 더 공부하면 좋을 것 같습니다. 다시 시도해보세요!{Style.RESET_ALL}\n")
        else:
            print(f"{Fore.RED}⚠️  보안에 대해 더 배워야 합니다. 보안 교육을 받아보세요!{Style.RESET_ALL}\n")
        
        # 점수 저장
        save_choice = input(f"{Fore.CYAN}점수를 저장하시겠습니까? (y/n): {Style.RESET_ALL}").strip().lower()
        if save_choice == 'y':
            self.save_score()
        
        # 리더보드 표시 여부
        leaderboard_choice = input(f"{Fore.CYAN}리더보드를 보시겠습니까? (y/n): {Style.RESET_ALL}").strip().lower()
        if leaderboard_choice == 'y':
            self.display_leaderboard()


def main():
    """
    게임의 메인 진입점
    
    커맨드 라인 인수를 파싱하고 SecurityGame 인스턴스를 생성하여
    게임을 실행합니다.
    """
    import argparse
    
    parser = argparse.ArgumentParser(
        description='보안 교육 게임 - 게임을 통해 보안 지식을 학습하세요!',
        epilog='예제: python security_game.py --questions 15'
    )
    parser.add_argument(
        '-q', '--questions',
        type=int,
        default=10,
        help='풀 문제 개수 (기본값: 10)'
    )
    parser.add_argument(
        '-l', '--leaderboard',
        action='store_true',
        help='리더보드만 표시하고 종료'
    )
    
    args = parser.parse_args()
    
    game = SecurityGame()
    
    if args.leaderboard:
        game.display_leaderboard()
    else:
        game.play_game(num_questions=args.questions)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}게임이 중단되었습니다. 다시 시작해주세요!{Style.RESET_ALL}")
        sys.exit(0)
