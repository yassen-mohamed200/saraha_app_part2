import { SECRET_KEY, WEB_CLIENT_ID } from "../../../config/config.service.js";
import {
  badRequestException,
  conflictException,
} from "../../common/Responses/responses.js";
import { create, findOne } from "../../DB/db.repository.js";
import userModel from "../../DB/models/user.model.js";
import { compareValue, hashValue } from "../../common/security/hash.js";
import { decryptValue, encryptValue } from "../../common/security/encrypt.js";
import { tokenType } from "../../common/enums/token.enums.js";
import {
  generateAccessAndRefreshToken,
  generateToken,
  getSignature,
} from "../../common/security/token.js";
import { OAuth2Client } from "google-auth-library";
import { providerEnum } from "../../common/enums/user.enums.js";
export async function signup(bodyData) {
  const { email } = bodyData;
  const isEmail = await findOne({ model: userModel, filters: { email } });
  if (isEmail) {
    return conflictException("email already exists");
  }
  bodyData.password = await hashValue({ plainText: bodyData.password });
  bodyData.phone = encryptValue({
    plainText: bodyData.phone,
    secretKey: SECRET_KEY,
  });
  const user = await create({ model: userModel, insertData: bodyData });
  return user;
}
export async function login(bodyData) {
  const { email, password } = bodyData;
  const user = await findOne({ model: userModel, filters: { email } });
  if (!user) {
    return conflictException("invalid email or password");
  }
  const isPassword = await compareValue({
    plainText: password,
    hashedValue: user.password,
  });
  if (!isPassword) {
    return conflictException("invalid email or password");
  }
  user.phone = decryptValue({
    encryptedText: user.phone,
    secretKey: SECRET_KEY,
  });
  const { accessToken, refreshToken } = generateAccessAndRefreshToken(user);
  
  return { user, accessToken, refreshToken };
}
async function verifyGoogleToken({ token }) {
  const client = new OAuth2Client();
  const ticket = await client.verifyIdToken({
    idToken: token,
    audience: WEB_CLIENT_ID,
  });
  const payload = ticket.getPayload();
  return payload;
}
export async function signupGmail(bodyData) {
  const { idToken } = bodyData;
  const payload = await verifyGoogleToken({ token: idToken });
  // console.log({payload});
  if (!payload.email_verified) {
    return badRequestException("email not verified");
  }
  const user = await findOne({
    model: userModel,
    filters: {
      email: payload.email,
    },
  });
  if (user) {
    if (user.provider === providerEnum.SYSTEM) {
      return conflictException(
        "account with this email already exists,please login",
      );
    }
    return { statuscode: 200, result: await loginGmail({ idToken }) };
  }
  const newUser = await create({
    model: userModel,
    insertData: {
      email: payload.email,
      userName: payload.name,
      profilePic: payload.picture,
      provider: providerEnum.GOOGLE,
      confirmEmail: true,
    },
  });
  const { accessToken, refreshToken } = generateAccessAndRefreshToken(newUser);

  return { statuscode: 201, result: { newUser, accessToken, refreshToken } };
}
export async function loginGmail(bodyData) {
  const { idToken } = bodyData;
  const payload = await verifyGoogleToken({ token: idToken });
  if (!payload.email_verified) {
    return badRequestException("email not verified");
  }
  const user = await findOne({
    model: userModel,
    filters: {
      email: payload.email,
      provider: providerEnum.GOOGLE,
    },
  });
  if (!user) {
    return signupGmail({ idToken });
  }
  const { accessToken, refreshToken } = generateAccessAndRefreshToken(user);
  return { statuscode: 200, result: { user, accessToken, refreshToken } };
}
