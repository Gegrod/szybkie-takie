
import {
  IsEmail,
  IsString,
  MinLength,
  MaxLength,
  Matches,
} from 'class-validator';

export class LoginDto {
  @IsEmail()
  email: string;

  @IsString()
  @MinLength(12)
  @MaxLength(128)
  password: string;
}

export class VerifyMfaDto {
  @IsString()
  challengeToken: string;

  @IsString()
  @Matches(/^\d{6}$/)
  code: string;
}

export class RefreshDto {
  @IsString()
  refreshToken: string;
}
