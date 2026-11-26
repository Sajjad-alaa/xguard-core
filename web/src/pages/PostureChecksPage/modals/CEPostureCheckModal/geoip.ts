import z from 'zod';
import { m } from '../../../../paraglide/messages';
import type { ApiDevicePosture } from '../../../../shared/api/types';

export const MAX_GEO_COUNTRIES = 250;
export const MAX_GEO_REGIONS = 500;

export const ISO_COUNTRY_CODE = /^[A-Z]{2}$/;
export const ISO_REGION_CODE = /^[A-Z]{2}-[A-Z0-9]{1,3}$/;

export interface GeoCountryOption {
  code: string;
  name: string;
}

export interface GeoRegionPreset {
  code: string;
  name: string;
  country: string;
}

const RAW_COUNTRIES: readonly [string, string][] = [
  ['AD', 'Andorra'],
  ['AE', 'United Arab Emirates'],
  ['AF', 'Afghanistan'],
  ['AG', 'Antigua and Barbuda'],
  ['AI', 'Anguilla'],
  ['AL', 'Albania'],
  ['AM', 'Armenia'],
  ['AO', 'Angola'],
  ['AQ', 'Antarctica'],
  ['AR', 'Argentina'],
  ['AS', 'American Samoa'],
  ['AT', 'Austria'],
  ['AU', 'Australia'],
  ['AW', 'Aruba'],
  ['AX', 'Aland Islands'],
  ['AZ', 'Azerbaijan'],
  ['BA', 'Bosnia and Herzegovina'],
  ['BB', 'Barbados'],
  ['BD', 'Bangladesh'],
  ['BE', 'Belgium'],
  ['BF', 'Burkina Faso'],
  ['BG', 'Bulgaria'],
  ['BH', 'Bahrain'],
  ['BI', 'Burundi'],
  ['BJ', 'Benin'],
  ['BL', 'Saint Barthelemy'],
  ['BM', 'Bermuda'],
  ['BN', 'Brunei'],
  ['BO', 'Bolivia'],
  ['BQ', 'Bonaire, Sint Eustatius and Saba'],
  ['BR', 'Brazil'],
  ['BS', 'Bahamas'],
  ['BT', 'Bhutan'],
  ['BV', 'Bouvet Island'],
  ['BW', 'Botswana'],
  ['BY', 'Belarus'],
  ['BZ', 'Belize'],
  ['CA', 'Canada'],
  ['CC', 'Cocos (Keeling) Islands'],
  ['CD', 'Congo (DRC)'],
  ['CF', 'Central African Republic'],
  ['CG', 'Congo'],
  ['CH', 'Switzerland'],
  ['CI', "Cote d'Ivoire"],
  ['CK', 'Cook Islands'],
  ['CL', 'Chile'],
  ['CM', 'Cameroon'],
  ['CN', 'China'],
  ['CO', 'Colombia'],
  ['CR', 'Costa Rica'],
  ['CU', 'Cuba'],
  ['CV', 'Cabo Verde'],
  ['CW', 'Curacao'],
  ['CX', 'Christmas Island'],
  ['CY', 'Cyprus'],
  ['CZ', 'Czechia'],
  ['DE', 'Germany'],
  ['DJ', 'Djibouti'],
  ['DK', 'Denmark'],
  ['DM', 'Dominica'],
  ['DO', 'Dominican Republic'],
  ['DZ', 'Algeria'],
  ['EC', 'Ecuador'],
  ['EE', 'Estonia'],
  ['EG', 'Egypt'],
  ['EH', 'Western Sahara'],
  ['ER', 'Eritrea'],
  ['ES', 'Spain'],
  ['ET', 'Ethiopia'],
  ['FI', 'Finland'],
  ['FJ', 'Fiji'],
  ['FK', 'Falkland Islands'],
  ['FM', 'Micronesia'],
  ['FO', 'Faroe Islands'],
  ['FR', 'France'],
  ['GA', 'Gabon'],
  ['GB', 'United Kingdom'],
  ['GD', 'Grenada'],
  ['GE', 'Georgia'],
  ['GF', 'French Guiana'],
  ['GG', 'Guernsey'],
  ['GH', 'Ghana'],
  ['GI', 'Gibraltar'],
  ['GL', 'Greenland'],
  ['GM', 'Gambia'],
  ['GN', 'Guinea'],
  ['GP', 'Guadeloupe'],
  ['GQ', 'Equatorial Guinea'],
  ['GR', 'Greece'],
  ['GS', 'South Georgia and South Sandwich Islands'],
  ['GT', 'Guatemala'],
  ['GU', 'Guam'],
  ['GW', 'Guinea-Bissau'],
  ['GY', 'Guyana'],
  ['HK', 'Hong Kong'],
  ['HM', 'Heard Island and McDonald Islands'],
  ['HN', 'Honduras'],
  ['HR', 'Croatia'],
  ['HT', 'Haiti'],
  ['HU', 'Hungary'],
  ['ID', 'Indonesia'],
  ['IE', 'Ireland'],
  ['IL', 'Israel'],
  ['IM', 'Isle of Man'],
  ['IN', 'India'],
  ['IO', 'British Indian Ocean Territory'],
  ['IQ', 'Iraq'],
  ['IR', 'Iran'],
  ['IS', 'Iceland'],
  ['IT', 'Italy'],
  ['JE', 'Jersey'],
  ['JM', 'Jamaica'],
  ['JO', 'Jordan'],
  ['JP', 'Japan'],
  ['KE', 'Kenya'],
  ['KG', 'Kyrgyzstan'],
  ['KH', 'Cambodia'],
  ['KI', 'Kiribati'],
  ['KM', 'Comoros'],
  ['KN', 'Saint Kitts and Nevis'],
  ['KP', 'North Korea'],
  ['KR', 'South Korea'],
  ['KW', 'Kuwait'],
  ['KY', 'Cayman Islands'],
  ['KZ', 'Kazakhstan'],
  ['LA', 'Laos'],
  ['LB', 'Lebanon'],
  ['LC', 'Saint Lucia'],
  ['LI', 'Liechtenstein'],
  ['LK', 'Sri Lanka'],
  ['LR', 'Liberia'],
  ['LS', 'Lesotho'],
  ['LT', 'Lithuania'],
  ['LU', 'Luxembourg'],
  ['LV', 'Latvia'],
  ['LY', 'Libya'],
  ['MA', 'Morocco'],
  ['MC', 'Monaco'],
  ['MD', 'Moldova'],
  ['ME', 'Montenegro'],
  ['MF', 'Saint Martin'],
  ['MG', 'Madagascar'],
  ['MH', 'Marshall Islands'],
  ['MK', 'North Macedonia'],
  ['ML', 'Mali'],
  ['MM', 'Myanmar'],
  ['MN', 'Mongolia'],
  ['MO', 'Macao'],
  ['MP', 'Northern Mariana Islands'],
  ['MQ', 'Martinique'],
  ['MR', 'Mauritania'],
  ['MS', 'Montserrat'],
  ['MT', 'Malta'],
  ['MU', 'Mauritius'],
  ['MV', 'Maldives'],
  ['MW', 'Malawi'],
  ['MX', 'Mexico'],
  ['MY', 'Malaysia'],
  ['MZ', 'Mozambique'],
  ['NA', 'Namibia'],
  ['NC', 'New Caledonia'],
  ['NE', 'Niger'],
  ['NF', 'Norfolk Island'],
  ['NG', 'Nigeria'],
  ['NI', 'Nicaragua'],
  ['NL', 'Netherlands'],
  ['NO', 'Norway'],
  ['NP', 'Nepal'],
  ['NR', 'Nauru'],
  ['NU', 'Niue'],
  ['NZ', 'New Zealand'],
  ['OM', 'Oman'],
  ['PA', 'Panama'],
  ['PE', 'Peru'],
  ['PF', 'French Polynesia'],
  ['PG', 'Papua New Guinea'],
  ['PH', 'Philippines'],
  ['PK', 'Pakistan'],
  ['PL', 'Poland'],
  ['PM', 'Saint Pierre and Miquelon'],
  ['PN', 'Pitcairn'],
  ['PR', 'Puerto Rico'],
  ['PS', 'Palestine'],
  ['PT', 'Portugal'],
  ['PW', 'Palau'],
  ['PY', 'Paraguay'],
  ['QA', 'Qatar'],
  ['RE', 'Reunion'],
  ['RO', 'Romania'],
  ['RS', 'Serbia'],
  ['RU', 'Russia'],
  ['RW', 'Rwanda'],
  ['SA', 'Saudi Arabia'],
  ['SB', 'Solomon Islands'],
  ['SC', 'Seychelles'],
  ['SD', 'Sudan'],
  ['SE', 'Sweden'],
  ['SG', 'Singapore'],
  ['SH', 'Saint Helena'],
  ['SI', 'Slovenia'],
  ['SJ', 'Svalbard and Jan Mayen'],
  ['SK', 'Slovakia'],
  ['SL', 'Sierra Leone'],
  ['SM', 'San Marino'],
  ['SN', 'Senegal'],
  ['SO', 'Somalia'],
  ['SR', 'Suriname'],
  ['SS', 'South Sudan'],
  ['ST', 'Sao Tome and Principe'],
  ['SV', 'El Salvador'],
  ['SX', 'Sint Maarten'],
  ['SY', 'Syria'],
  ['SZ', 'Eswatini'],
  ['TC', 'Turks and Caicos Islands'],
  ['TD', 'Chad'],
  ['TF', 'French Southern Territories'],
  ['TG', 'Togo'],
  ['TH', 'Thailand'],
  ['TJ', 'Tajikistan'],
  ['TK', 'Tokelau'],
  ['TL', 'Timor-Leste'],
  ['TM', 'Turkmenistan'],
  ['TN', 'Tunisia'],
  ['TO', 'Tonga'],
  ['TR', 'Turkey'],
  ['TT', 'Trinidad and Tobago'],
  ['TV', 'Tuvalu'],
  ['TW', 'Taiwan'],
  ['TZ', 'Tanzania'],
  ['UA', 'Ukraine'],
  ['UG', 'Uganda'],
  ['UM', 'U.S. Minor Outlying Islands'],
  ['US', 'United States'],
  ['UY', 'Uruguay'],
  ['UZ', 'Uzbekistan'],
  ['VA', 'Vatican City'],
  ['VC', 'Saint Vincent and the Grenadines'],
  ['VE', 'Venezuela'],
  ['VG', 'British Virgin Islands'],
  ['VI', 'U.S. Virgin Islands'],
  ['VN', 'Vietnam'],
  ['VU', 'Vanuatu'],
  ['WF', 'Wallis and Futuna'],
  ['WS', 'Samoa'],
  ['YE', 'Yemen'],
  ['YT', 'Mayotte'],
  ['ZA', 'South Africa'],
  ['ZM', 'Zambia'],
  ['ZW', 'Zimbabwe'],
];

export const GEO_COUNTRY_OPTIONS: readonly GeoCountryOption[] = RAW_COUNTRIES.map(
  ([code, name]) => ({ code, name }),
).sort((a, b) => a.name.localeCompare(b.name));

const COUNTRY_NAME_BY_CODE = new Map(RAW_COUNTRIES);

const RAW_REGIONS: readonly [string, string, string][] = [
  ['US-AL', 'Alabama', 'United States'],
  ['US-AK', 'Alaska', 'United States'],
  ['US-AZ', 'Arizona', 'United States'],
  ['US-AR', 'Arkansas', 'United States'],
  ['US-CA', 'California', 'United States'],
  ['US-CO', 'Colorado', 'United States'],
  ['US-CT', 'Connecticut', 'United States'],
  ['US-DE', 'Delaware', 'United States'],
  ['US-DC', 'District of Columbia', 'United States'],
  ['US-FL', 'Florida', 'United States'],
  ['US-GA', 'Georgia', 'United States'],
  ['US-HI', 'Hawaii', 'United States'],
  ['US-ID', 'Idaho', 'United States'],
  ['US-IL', 'Illinois', 'United States'],
  ['US-IN', 'Indiana', 'United States'],
  ['US-IA', 'Iowa', 'United States'],
  ['US-KS', 'Kansas', 'United States'],
  ['US-KY', 'Kentucky', 'United States'],
  ['US-LA', 'Louisiana', 'United States'],
  ['US-ME', 'Maine', 'United States'],
  ['US-MD', 'Maryland', 'United States'],
  ['US-MA', 'Massachusetts', 'United States'],
  ['US-MI', 'Michigan', 'United States'],
  ['US-MN', 'Minnesota', 'United States'],
  ['US-MS', 'Mississippi', 'United States'],
  ['US-MO', 'Missouri', 'United States'],
  ['US-MT', 'Montana', 'United States'],
  ['US-NE', 'Nebraska', 'United States'],
  ['US-NV', 'Nevada', 'United States'],
  ['US-NH', 'New Hampshire', 'United States'],
  ['US-NJ', 'New Jersey', 'United States'],
  ['US-NM', 'New Mexico', 'United States'],
  ['US-NY', 'New York', 'United States'],
  ['US-NC', 'North Carolina', 'United States'],
  ['US-ND', 'North Dakota', 'United States'],
  ['US-OH', 'Ohio', 'United States'],
  ['US-OK', 'Oklahoma', 'United States'],
  ['US-OR', 'Oregon', 'United States'],
  ['US-PA', 'Pennsylvania', 'United States'],
  ['US-RI', 'Rhode Island', 'United States'],
  ['US-SC', 'South Carolina', 'United States'],
  ['US-SD', 'South Dakota', 'United States'],
  ['US-TN', 'Tennessee', 'United States'],
  ['US-TX', 'Texas', 'United States'],
  ['US-UT', 'Utah', 'United States'],
  ['US-VT', 'Vermont', 'United States'],
  ['US-VA', 'Virginia', 'United States'],
  ['US-WA', 'Washington', 'United States'],
  ['US-WV', 'West Virginia', 'United States'],
  ['US-WI', 'Wisconsin', 'United States'],
  ['US-WY', 'Wyoming', 'United States'],
  ['CA-AB', 'Alberta', 'Canada'],
  ['CA-BC', 'British Columbia', 'Canada'],
  ['CA-MB', 'Manitoba', 'Canada'],
  ['CA-NB', 'New Brunswick', 'Canada'],
  ['CA-NL', 'Newfoundland and Labrador', 'Canada'],
  ['CA-NS', 'Nova Scotia', 'Canada'],
  ['CA-ON', 'Ontario', 'Canada'],
  ['CA-PE', 'Prince Edward Island', 'Canada'],
  ['CA-QC', 'Quebec', 'Canada'],
  ['CA-SK', 'Saskatchewan', 'Canada'],
  ['GB-ENG', 'England', 'United Kingdom'],
  ['GB-SCT', 'Scotland', 'United Kingdom'],
  ['GB-WLS', 'Wales', 'United Kingdom'],
  ['GB-NIR', 'Northern Ireland', 'United Kingdom'],
  ['DE-BW', 'Baden-Wurttemberg', 'Germany'],
  ['DE-BY', 'Bavaria', 'Germany'],
  ['DE-BE', 'Berlin', 'Germany'],
  ['DE-HH', 'Hamburg', 'Germany'],
  ['DE-HE', 'Hesse', 'Germany'],
  ['DE-NW', 'North Rhine-Westphalia', 'Germany'],
  ['FR-IDF', 'Ile-de-France', 'France'],
  ['FR-ARA', 'Auvergne-Rhone-Alpes', 'France'],
  ['FR-PAC', 'Provence-Alpes-Cote dAzur', 'France'],
  ['AU-NSW', 'New South Wales', 'Australia'],
  ['AU-VIC', 'Victoria', 'Australia'],
  ['AU-QLD', 'Queensland', 'Australia'],
  ['AU-WA', 'Western Australia', 'Australia'],
  ['AU-SA', 'South Australia', 'Australia'],
  ['PL-MZ', 'Masovian', 'Poland'],
  ['PL-MA', 'Lesser Poland', 'Poland'],
  ['PL-DS', 'Lower Silesian', 'Poland'],
  ['PL-PM', 'Pomeranian', 'Poland'],
  ['CH-ZH', 'Zurich', 'Switzerland'],
  ['CH-GE', 'Geneva', 'Switzerland'],
  ['NL-NH', 'North Holland', 'Netherlands'],
  ['NL-ZH', 'South Holland', 'Netherlands'],
  ['JP-13', 'Tokyo', 'Japan'],
  ['JP-27', 'Osaka', 'Japan'],
  ['IN-KA', 'Karnataka', 'India'],
  ['IN-MH', 'Maharashtra', 'India'],
  ['IN-DL', 'Delhi', 'India'],
  ['BR-SP', 'Sao Paulo', 'Brazil'],
  ['BR-RJ', 'Rio de Janeiro', 'Brazil'],
];

export const GEO_REGION_PRESETS: readonly GeoRegionPreset[] = RAW_REGIONS.map(
  ([code, name, country]) => ({ code, name, country }),
);

const REGION_NAME_BY_CODE = new Map(
  RAW_REGIONS.map(([code, name]) => [code, name] as const),
);

export const normalizeGeoCode = (value: string): string => value.trim().toUpperCase();

export const normalizeCountryList = (codes: readonly string[]): string[] => {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const raw of codes) {
    const code = normalizeGeoCode(raw);
    if (code && !seen.has(code)) {
      seen.add(code);
      result.push(code);
    }
  }
  return result;
};

export const normalizeRegionList = (codes: readonly string[]): string[] => {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const raw of codes) {
    const code = normalizeGeoCode(raw);
    if (code && !seen.has(code)) {
      seen.add(code);
      result.push(code);
    }
  }
  return result;
};

export const countryName = (code: string): string | undefined =>
  COUNTRY_NAME_BY_CODE.get(normalizeGeoCode(code));

export const formatCountryLabel = (code: string): string => {
  const normalized = normalizeGeoCode(code);
  const name = COUNTRY_NAME_BY_CODE.get(normalized);
  return name ? `${name} (${normalized})` : normalized;
};

export const regionName = (code: string): string | undefined =>
  REGION_NAME_BY_CODE.get(normalizeGeoCode(code));

export const formatRegionLabel = (code: string): string => {
  const normalized = normalizeGeoCode(code);
  const name = REGION_NAME_BY_CODE.get(normalized);
  return name ? `${name} (${normalized})` : normalized;
};

export type GeoIpFields = {
  geo_allowed_countries: string[];
  geo_blocked_countries: string[];
  geo_allowed_regions: string[];
  geo_blocked_regions: string[];
  geo_allow_private_ips: boolean;
};

export const geoIpSchema = {
  geo_allowed_countries: z.array(z.string()),
  geo_blocked_countries: z.array(z.string()),
  geo_allowed_regions: z.array(z.string()),
  geo_blocked_regions: z.array(z.string()),
  geo_allow_private_ips: z.boolean(),
};

export const geoIpDefaults = (): GeoIpFields => ({
  geo_allowed_countries: [],
  geo_blocked_countries: [],
  geo_allowed_regions: [],
  geo_blocked_regions: [],
  geo_allow_private_ips: false,
});

export const geoIpFromPosture = (posture: ApiDevicePosture): GeoIpFields => ({
  geo_allowed_countries: normalizeCountryList(posture.geo_allowed_countries ?? []),
  geo_blocked_countries: normalizeCountryList(posture.geo_blocked_countries ?? []),
  geo_allowed_regions: normalizeRegionList(posture.geo_allowed_regions ?? []),
  geo_blocked_regions: normalizeRegionList(posture.geo_blocked_regions ?? []),
  geo_allow_private_ips: posture.geo_allow_private_ips === true,
});

export type GeoIpFieldErrors = {
  allowedCountries?: string;
  blockedCountries?: string;
  allowedRegions?: string;
  blockedRegions?: string;
};

export const getGeoIpValidationErrors = (values: GeoIpFields): GeoIpFieldErrors => {
  const errors: GeoIpFieldErrors = {};
  const allowedCountries = normalizeCountryList(values.geo_allowed_countries);
  const blockedCountries = normalizeCountryList(values.geo_blocked_countries);
  const allowedRegions = normalizeRegionList(values.geo_allowed_regions);
  const blockedRegions = normalizeRegionList(values.geo_blocked_regions);

  if (allowedCountries.some((code) => !ISO_COUNTRY_CODE.test(code))) {
    errors.allowedCountries = m.posture_checks_form_error_geo_country_code();
  } else if (allowedCountries.length > MAX_GEO_COUNTRIES) {
    errors.allowedCountries = m.posture_checks_form_error_geo_country_limit({
      max: MAX_GEO_COUNTRIES,
    });
  }

  if (blockedCountries.some((code) => !ISO_COUNTRY_CODE.test(code))) {
    errors.blockedCountries = m.posture_checks_form_error_geo_country_code();
  } else if (blockedCountries.length > MAX_GEO_COUNTRIES) {
    errors.blockedCountries = m.posture_checks_form_error_geo_country_limit({
      max: MAX_GEO_COUNTRIES,
    });
  }

  const allowedCountrySet = new Set(allowedCountries);
  const blockedCountrySet = new Set(blockedCountries);
  const conflictingCountries = blockedCountries.filter((c) => allowedCountrySet.has(c));
  if (conflictingCountries.length > 0 && !errors.blockedCountries) {
    errors.blockedCountries = m.posture_checks_form_error_geo_country_conflict({
      codes: conflictingCountries.join(', '),
    });
  }

  if (allowedRegions.some((code) => !ISO_REGION_CODE.test(code))) {
    errors.allowedRegions = m.posture_checks_form_error_geo_region_code();
  } else if (allowedRegions.length > MAX_GEO_REGIONS) {
    errors.allowedRegions = m.posture_checks_form_error_geo_region_limit({
      max: MAX_GEO_REGIONS,
    });
  } else {
    const blockedParentRegions = allowedRegions.filter((region) =>
      blockedCountrySet.has(region.slice(0, 2)),
    );
    if (blockedParentRegions.length > 0) {
      errors.allowedRegions = m.posture_checks_form_error_geo_region_in_blocked_country({
        codes: blockedParentRegions.join(', '),
      });
    }
  }

  if (blockedRegions.some((code) => !ISO_REGION_CODE.test(code))) {
    errors.blockedRegions = m.posture_checks_form_error_geo_region_code();
  } else if (blockedRegions.length > MAX_GEO_REGIONS) {
    errors.blockedRegions = m.posture_checks_form_error_geo_region_limit({
      max: MAX_GEO_REGIONS,
    });
  }

  const allowedRegionSet = new Set(allowedRegions);
  const conflictingRegions = blockedRegions.filter((r) => allowedRegionSet.has(r));
  if (conflictingRegions.length > 0 && !errors.blockedRegions) {
    errors.blockedRegions = m.posture_checks_form_error_geo_region_conflict({
      codes: conflictingRegions.join(', '),
    });
  }

  return errors;
};

export const validateGeoIpFields = (values: GeoIpFields, ctx: z.RefinementCtx): void => {
  const errors = getGeoIpValidationErrors(values);
  if (errors.allowedCountries) {
    ctx.addIssue({
      code: 'custom',
      path: ['geo_allowed_countries'],
      message: errors.allowedCountries,
    });
  }
  if (errors.blockedCountries) {
    ctx.addIssue({
      code: 'custom',
      path: ['geo_blocked_countries'],
      message: errors.blockedCountries,
    });
  }
  if (errors.allowedRegions) {
    ctx.addIssue({
      code: 'custom',
      path: ['geo_allowed_regions'],
      message: errors.allowedRegions,
    });
  }
  if (errors.blockedRegions) {
    ctx.addIssue({
      code: 'custom',
      path: ['geo_blocked_regions'],
      message: errors.blockedRegions,
    });
  }
};
