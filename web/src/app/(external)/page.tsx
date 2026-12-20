import { LandingPage } from "./_components/landing-page";

// 공개 랜딩페이지. 로그인 없이 열리며, 설치 파일과 기능 소개를 함께 제공한다.
// 실제 앱 화면은 /function/* 이하에 있고 인증이 필요하다.
export default function Home() {
  return <LandingPage />;
}
