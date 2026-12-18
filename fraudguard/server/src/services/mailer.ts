import nodemailer from "nodemailer";
import { config } from "../config.js";

const transport = nodemailer.createTransport({
  host: config.smtpHost, port: config.smtpPort, secure: false, ignoreTLS: true,
  connectionTimeout: 3000, greetingTimeout: 3000, socketTimeout: 5000,
});

// В режиме MAIL_MODE=smtp письмо уходит на тестовый сервер Mailpit; в режиме console — в журнал
export async function sendVerificationEmail(to: string, link: string): Promise<void> {
  const text = `Подтвердите адрес электронной почты, перейдя по ссылке:\n${link}\n\nСсылка действует 24 часа.`;
  if (config.mailMode === "console") { console.log(`[mail] ${to}: ${link}`); return; }
  try {
    await transport.sendMail({ from: "FraudGuard <noreply@fraudguard.local>", to, subject: "Подтверждение адреса", text });
  } catch (e) {
    // ошибка почты не должна раскрывать, существует ли учётная запись, поэтому только в журнал
    console.error("Не удалось отправить письмо:", (e as Error).message);
  }
}
