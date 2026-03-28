import { tokenType } from "../../common/enums/token.enums.js";
import {
  generateToken,
  getSignature,
} from "../../common/security/token.js";

export const getUserProfile = async (userData) => {
  try {
    return userData;
  } catch (error) {
    throw error;
  }
};
export const renewToken = async (userData) => {
  console.log({userData});
  
  const { accessSignature } = getSignature(userData.role);
  const newAccessToken = generateToken({
    signature: accessSignature,
    options: {
      expiresIn: 60 * 30,
      subject: userData._id.toString(),
      audience: [userData.role, tokenType.ACCESS],
    },
  });
  return { newAccessToken };
};
